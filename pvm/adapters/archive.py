"""Offline archive format and cryptographic adapters for workspace checkpoints."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType
from typing import Protocol


FORMAT_VERSION = 1
MAX_ARTIFACT_BYTES = 32 * 1024 * 1024
MAX_MANIFEST_BYTES = 256 * 1024
MAX_SIGNATURE_BYTES = 16 * 1024
MAX_VERSION_ENTRIES = 1024
_BLOB_NAMES = ("database", "state", "keys")
_MANIFEST = "manifest.age"
_SIGNATURE = "manifest.minisig"
_COMPLETE = "COMPLETE"
_COMPLETE_CONTENT = b"pvm-archive-v1\n"


class ArchiveError(ValueError):
    """An offline archive cannot be created or accepted."""


class ArchiveCipher(Protocol):
    def encrypt(self, plaintext: bytes) -> bytes: ...

    def decrypt(self, ciphertext: bytes) -> bytes: ...


class ArchiveSigner(Protocol):
    def sign(self, ciphertext: bytes) -> bytes: ...


class ArchiveVerifier(Protocol):
    def verify(self, ciphertext: bytes, signature: bytes) -> bool: ...


@dataclass(frozen=True)
class StateVersion:
    lineage: str
    serial: int


@dataclass(frozen=True)
class BackupMetadata:
    project_id: str
    bundle_id: str
    writer_epoch: int
    checkpoint_seq: int
    db_revision: str
    schema_version: str
    tool_versions: Mapping[str, str]
    state_versions: Mapping[str, StateVersion]
    key_versions: Mapping[str, int]

    def __post_init__(self) -> None:
        _check_text(self.project_id, self.bundle_id, self.db_revision, self.schema_version)
        _check_number(self.writer_epoch, self.checkpoint_seq)
        for attr in ("tool_versions", "state_versions", "key_versions"):
            versions = getattr(self, attr)
            if not isinstance(versions, Mapping) or len(versions) > MAX_VERSION_ENTRIES:
                raise ArchiveError("Invalid archive version inventory.")
            snapshot = dict(versions)
            _check_text(*snapshot)
            object.__setattr__(self, attr, MappingProxyType(snapshot))
        _check_text(*self.tool_versions.values())
        _check_number(*self.key_versions.values())
        for version in self.state_versions.values():
            if not isinstance(version, StateVersion):
                raise ArchiveError("Invalid archive State version.")
            _check_text(version.lineage)
            _check_number(version.serial)


@dataclass(frozen=True)
class BackupPayloads:
    database: bytes = field(repr=False)
    state: bytes = field(repr=False)
    keys: bytes = field(repr=False)


@dataclass(frozen=True)
class ArchiveBundle:
    artifacts: BackupPayloads
    manifest: bytes = field(repr=False)
    signature: bytes = field(repr=False)


class BackupArchive:
    """Seal checkpoint payloads and verify them against a trusted checkpoint record."""

    def __init__(
        self,
        cipher: ArchiveCipher,
        verifier: ArchiveVerifier,
        signer: ArchiveSigner | None = None,
    ) -> None:
        self._cipher = cipher
        self._verifier = verifier
        self._signer = signer

    def create(self, metadata: BackupMetadata, payloads: BackupPayloads) -> ArchiveBundle:
        if self._signer is None:
            raise ArchiveError("An offline archive signer is required.")
        for name in _BLOB_NAMES:
            _bounded(getattr(payloads, name), MAX_ARTIFACT_BYTES)
        encrypted = {
            name: _bounded(self._cipher.encrypt(getattr(payloads, name)), MAX_ARTIFACT_BYTES)
            for name in _BLOB_NAMES
        }
        manifest = _manifest(metadata, encrypted)
        ciphertext = _bounded(self._cipher.encrypt(manifest), MAX_MANIFEST_BYTES)
        signature = _bounded(self._signer.sign(ciphertext), MAX_SIGNATURE_BYTES)
        if not self._verifier.verify(ciphertext, signature):
            raise ArchiveError("Archive signature verification failed.")
        return ArchiveBundle(BackupPayloads(**encrypted), ciphertext, signature)

    def validate_candidate(self, bundle: ArchiveBundle, expected: BackupMetadata) -> BackupPayloads:
        """Return verified plaintext to the caller for isolated content validation."""
        _check_bundle_bounds(bundle)
        if not self._verifier.verify(bundle.manifest, bundle.signature):
            raise ArchiveError("Archive signature verification failed.")

        # Compare the exact canonical manifest emitted by this format version. This
        # rejects duplicate, unknown, or ill-typed fields without parsing untrusted JSON.
        encrypted = {name: getattr(bundle.artifacts, name) for name in _BLOB_NAMES}
        manifest = _bounded(self._cipher.decrypt(bundle.manifest), MAX_MANIFEST_BYTES)
        if manifest != _manifest(expected, encrypted):
            raise ArchiveError("Archive manifest does not match the trusted checkpoint or artifacts.")

        verified = {
            name: _bounded(self._cipher.decrypt(data), MAX_ARTIFACT_BYTES)
            for name, data in encrypted.items()
        }
        return BackupPayloads(**verified)


def write_bundle(target: Path, bundle: ArchiveBundle) -> None:
    """Stage and read back ciphertext before publishing a new completed directory."""
    _check_bundle_bounds(bundle)
    files = {_MANIFEST: bundle.manifest, _SIGNATURE: bundle.signature}
    files.update({f"{name}.age": getattr(bundle.artifacts, name) for name in _BLOB_NAMES})
    try:
        with TemporaryDirectory(prefix=".pvm-archive-", dir=target.parent) as work:
            staging = Path(work)
            for name, data in files.items():
                _write_new(staging / name, data)
            for name, data in files.items():
                if _read_regular(staging / name, len(data)) != data:
                    raise ArchiveError("Archive read-back verification failed.")
            target.mkdir(mode=0o700)
            for name in files:
                (staging / name).rename(target / name)
            _write_new(target / _COMPLETE, _COMPLETE_CONTENT)
    except OSError:
        raise ArchiveError("Could not write a new archive directory.") from None


def read_bundle(source: Path) -> ArchiveBundle:
    """Read a completed ciphertext bundle using only fixed, bounded file names."""
    try:
        _check_file_type(source.lstat(), stat.S_IFDIR)
        if _read_regular(source / _COMPLETE, len(_COMPLETE_CONTENT)) != _COMPLETE_CONTENT:
            raise ArchiveError("Invalid archive completion marker.")
        manifest = _read_regular(source / _MANIFEST, MAX_MANIFEST_BYTES)
        signature = _read_regular(source / _SIGNATURE, MAX_SIGNATURE_BYTES)
        artifacts = {
            name: _read_regular(source / f"{name}.age", MAX_ARTIFACT_BYTES) for name in _BLOB_NAMES
        }
    except OSError:
        raise ArchiveError("Could not read a complete archive directory.") from None
    return ArchiveBundle(BackupPayloads(**artifacts), manifest, signature)


def _manifest(metadata: BackupMetadata, encrypted: Mapping[str, bytes]) -> bytes:
    document = {
        "format_version": FORMAT_VERSION,
        "project_id": metadata.project_id,
        "bundle_id": metadata.bundle_id,
        "writer_epoch": metadata.writer_epoch,
        "checkpoint_seq": metadata.checkpoint_seq,
        "db_revision": metadata.db_revision,
        "schema_version": metadata.schema_version,
        "tool_versions": dict(metadata.tool_versions),
        "state_versions": {
            scope: {"lineage": version.lineage, "serial": version.serial}
            for scope, version in metadata.state_versions.items()
        },
        "key_versions": dict(metadata.key_versions),
        "artifacts": {
            name: {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            for name, data in encrypted.items()
        },
    }
    contents = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")
    return _bounded(contents, MAX_MANIFEST_BYTES)


def _check_text(*values: str) -> None:
    if any(
        type(value) is not str or not 0 < len(value) <= 256 or not value.isprintable()
        for value in values
    ):
        raise ArchiveError("Invalid archive identity or version text.")


def _check_number(*values: int) -> None:
    if any(type(value) is not int or not 0 <= value < 2**63 for value in values):
        raise ArchiveError("Invalid archive epoch, checkpoint, or version number.")


def _bounded(data: bytes, limit: int) -> bytes:
    if type(data) is not bytes or not 0 < len(data) <= limit:
        raise ArchiveError("Archive data has an invalid type or size.")
    return data


def _check_bundle_bounds(bundle: ArchiveBundle) -> None:
    _bounded(bundle.manifest, MAX_MANIFEST_BYTES)
    _bounded(bundle.signature, MAX_SIGNATURE_BYTES)
    for name in _BLOB_NAMES:
        _bounded(getattr(bundle.artifacts, name), MAX_ARTIFACT_BYTES)


def _write_new(path: Path, data: bytes) -> None:
    with path.open("xb") as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())


def _check_file_type(info: os.stat_result, expected: int) -> None:
    attributes = getattr(info, "st_file_attributes", 0)
    if stat.S_IFMT(info.st_mode) != expected or attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ArchiveError("Archive path is not a regular file or directory of the expected type.")


def _read_regular(path: Path, limit: int) -> bytes:
    before = path.lstat()
    _check_file_type(before, stat.S_IFREG)
    if not 0 < before.st_size <= limit:
        raise ArchiveError("Archive file has an invalid size.")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        current = os.fstat(stream.fileno())
        _check_file_type(current, stat.S_IFREG)
        if not os.path.samestat(before, current):
            raise ArchiveError("Archive file changed during read.")
        return _bounded(stream.read(limit + 1), limit)


class AgeCipher:
    """Invoke age with native public recipients and an operator-supplied identity path."""

    def __init__(
        self,
        *,
        recipients: Sequence[str] = (),
        identity_file: Path | None = None,
        executable: str = "age",
    ) -> None:
        self._recipients = tuple(recipients)
        if any(not re.fullmatch(r"age1[0-9a-z]{58}", recipient) for recipient in self._recipients):
            raise ArchiveError("Expected native age public recipients.")
        self._identity_file = identity_file.absolute() if identity_file is not None else None
        self._executable = executable

    def encrypt(self, plaintext: bytes) -> bytes:
        if not self._recipients:
            raise ArchiveError("Archive encryption requires an age recipient.")
        _bounded(plaintext, MAX_ARTIFACT_BYTES)
        recipients = [f"--recipient={recipient}" for recipient in self._recipients]
        return _run_tool([self._executable, "--encrypt", *recipients], data=plaintext).stdout

    def decrypt(self, ciphertext: bytes) -> bytes:
        if self._identity_file is None:
            raise ArchiveError("Archive decryption requires an age identity file.")
        _bounded(ciphertext, MAX_ARTIFACT_BYTES)
        return _run_tool(
            [self._executable, "--decrypt", f"--identity={self._identity_file}"], data=ciphertext,
        ).stdout


class MinisignSigner:
    """Sign manifest ciphertext using an operator-controlled offline secret-key file.

    The caller can supply a passphrase reader for an encrypted signing key.
    """

    def __init__(
        self,
        secret_key_file: Path,
        *,
        read_passphrase: Callable[[], bytes] | None = None,
        executable: str = "minisign",
    ) -> None:
        self._key_file = secret_key_file.absolute()
        self._read_passphrase = read_passphrase
        self._executable = executable

    def sign(self, ciphertext: bytes) -> bytes:
        _bounded(ciphertext, MAX_MANIFEST_BYTES)
        stdin = None
        if self._read_passphrase is not None:
            passphrase = self._read_passphrase()
            if not isinstance(passphrase, bytes) or any(char in passphrase for char in b"\0\r\n"):
                raise ArchiveError("Invalid minisign passphrase input.")
            stdin = passphrase + b"\n"
        with TemporaryDirectory(prefix="pvm-sign-") as work:
            manifest, signature = Path(work) / _MANIFEST, Path(work) / _SIGNATURE
            manifest.write_bytes(ciphertext)
            _run_tool(
                [self._executable, "-S", "-s", str(self._key_file), "-m", str(manifest),
                 "-x", str(signature), "-t", "PVM archive manifest"],
                data=stdin,
            )
            return _read_regular(signature, MAX_SIGNATURE_BYTES)


class MinisignVerifier:
    """Verify with a public key pinned by the caller independently of the archive."""

    def __init__(self, public_key: str, *, executable: str = "minisign") -> None:
        if not re.fullmatch(r"[A-Za-z0-9+/]{56}", public_key):
            raise ArchiveError("Expected a base64 minisign public key.")
        self._public_key = public_key
        self._executable = executable

    def verify(self, ciphertext: bytes, signature: bytes) -> bool:
        _bounded(ciphertext, MAX_MANIFEST_BYTES)
        _bounded(signature, MAX_SIGNATURE_BYTES)
        with TemporaryDirectory(prefix="pvm-verify-") as work:
            manifest, detached = Path(work) / _MANIFEST, Path(work) / _SIGNATURE
            manifest.write_bytes(ciphertext)
            detached.write_bytes(signature)
            outcome = _run_tool(
                [self._executable, "-V", "-q", "-P", self._public_key, "-m", str(manifest),
                 "-x", str(detached)],
                require_success=False,
            )
            return outcome.returncode == 0


def _run_tool(
    args: list[str],
    *,
    data: bytes | None = None,
    require_success: bool = True,
) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=require_success,
            timeout=120, input=data, stdin=subprocess.DEVNULL if data is None else None,
        )
    except (OSError, subprocess.SubprocessError):
        raise ArchiveError("Archive cryptography command failed.") from None
