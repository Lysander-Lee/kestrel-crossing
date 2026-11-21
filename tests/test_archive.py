from dataclasses import replace
import hashlib
import hmac
import json
from pathlib import Path
import subprocess

import pytest

from pvm.adapters import archive
from pvm.adapters.archive import (
    AgeCipher,
    ArchiveError,
    BackupArchive,
    BackupMetadata,
    BackupPayloads,
    MinisignSigner,
    MinisignVerifier,
    StateVersion,
    read_bundle,
    write_bundle,
)


class RecordingCipher:
    """Reversible transform for tests. It provides no confidentiality."""

    def __init__(self):
        self.encryptions = []
        self.decryptions = []

    def encrypt(self, plaintext):
        self.encryptions.append(plaintext)
        return bytes([len(self.encryptions)]) + plaintext[::-1]

    def decrypt(self, ciphertext):
        self.decryptions.append(ciphertext)
        return ciphertext[1:][::-1]


class TestAuthenticator:
    __test__ = False

    def __init__(self, key=b"synthetic test-only HMAC key"):
        self.key = key

    def sign(self, ciphertext):
        return hmac.digest(self.key, ciphertext, "sha256")

    def verify(self, ciphertext, signature):
        return hmac.compare_digest(signature, self.sign(ciphertext))


@pytest.fixture
def checkpoint():
    metadata = BackupMetadata(
        project_id="test-project",
        bundle_id="test-bundle-0042",
        writer_epoch=7,
        checkpoint_seq=42,
        db_revision="0001_workspace",
        schema_version="1",
        tool_versions={"terraform": "test-1.0", "pvm": "test-1.1"},
        state_versions={"test-scope": StateVersion("test-state-lineage", 5)},
        key_versions={"test-key-reference": 2},
    )
    payloads = BackupPayloads(b"synthetic SQLite", b"synthetic State", b"synthetic key archive")
    cipher, authenticator = RecordingCipher(), TestAuthenticator()
    service = BackupArchive(cipher, authenticator, authenticator)
    bundle = service.create(metadata, payloads)
    return metadata, payloads, cipher, authenticator, service, bundle


def test_round_trip_keeps_ciphertexts_and_signature_separate(checkpoint, tmp_path):
    metadata, payloads, cipher, authenticator, service, bundle = checkpoint
    target = tmp_path / "bundle"
    write_bundle(target, bundle)

    assert {entry.name for entry in target.iterdir()} == {
        "database.age", "state.age", "keys.age", "manifest.age", "manifest.minisig", "COMPLETE",
    }
    assert (target / "database.age").read_bytes() == bundle.artifacts.database
    assert (target / "state.age").read_bytes() == bundle.artifacts.state
    assert (target / "keys.age").read_bytes() == bundle.artifacts.keys
    assert authenticator.verify((target / "manifest.age").read_bytes(), bundle.signature)
    manifest = json.loads(cipher.encryptions[3])
    assert manifest["project_id"] == metadata.project_id
    assert manifest["artifacts"]["keys"]["sha256"] == hashlib.sha256(bundle.artifacts.keys).hexdigest()
    assert cipher.encryptions[:3] == [payloads.database, payloads.state, payloads.keys]

    assert service.validate_candidate(read_bundle(target), metadata) == payloads
    assert cipher.decryptions == [
        bundle.manifest, bundle.artifacts.database, bundle.artifacts.state, bundle.artifacts.keys,
    ]
    assert read_bundle(target) == bundle
    assert payloads.keys.decode() not in repr(payloads)


def test_wrong_signer_or_modified_signature_is_rejected_before_decryption(checkpoint):
    metadata, _, cipher, _, service, bundle = checkpoint
    wrong_public_key = BackupArchive(cipher, TestAuthenticator(b"other synthetic signer"))
    with pytest.raises(ArchiveError, match="signature verification failed"):
        wrong_public_key.validate_candidate(bundle, metadata)
    with pytest.raises(ArchiveError, match="signature verification failed"):
        service.validate_candidate(replace(bundle, signature=b"bad signature"), metadata)
    with pytest.raises(ArchiveError, match="signature verification failed"):
        service.validate_candidate(replace(bundle, manifest=b"bad manifest"), metadata)
    assert cipher.decryptions == []


@pytest.mark.parametrize("override", [
    {"project_id": "another-project"},
    {"bundle_id": "another-bundle"},
    {"writer_epoch": 8},
    {"checkpoint_seq": 43},
    {"db_revision": "0002_future_revision"},
    {"schema_version": "future"},
    {"tool_versions": {"terraform": "different"}},
    {"state_versions": {"test-scope": StateVersion("another-lineage", 5)}},
    {"state_versions": {"test-scope": StateVersion("test-state-lineage", 6)}},
    {"key_versions": {"test-key-reference": 3}},
])
def test_trusted_checkpoint_mismatch_rejects_before_artifact_decryption(checkpoint, override):
    metadata, _, cipher, _, service, bundle = checkpoint
    with pytest.raises(ArchiveError, match="does not match"):
        service.validate_candidate(bundle, replace(metadata, **override))
    assert cipher.decryptions == [bundle.manifest]


@pytest.mark.parametrize("artifact", ["database", "state", "keys"])
def test_mixed_bundle_rejects_before_decrypting_any_artifact(checkpoint, artifact):
    metadata, payloads, cipher, _, service, bundle = checkpoint
    other = service.create(replace(metadata, bundle_id="other-bundle"), payloads)
    mixed = replace(bundle, artifacts=replace(
        bundle.artifacts, **{artifact: getattr(other.artifacts, artifact)},
    ))
    with pytest.raises(ArchiveError, match="does not match"):
        service.validate_candidate(mixed, metadata)
    assert cipher.decryptions == [bundle.manifest]


@pytest.mark.parametrize("manifest_edit", [
    (b'"format_version":1', b'"format_version":2'),
    (b'"format_version":1', b'"format_version":true'),
    (b'"format_version":1', b'"format_version":0,"format_version":1'),
])
def test_unsupported_or_ambiguous_manifest_is_rejected_even_when_signed(checkpoint, manifest_edit):
    metadata, _, cipher, authenticator, service, bundle = checkpoint
    manifest = cipher.encrypt(cipher.encryptions[3].replace(*manifest_edit))
    changed = replace(bundle, manifest=manifest, signature=authenticator.sign(manifest))
    with pytest.raises(ArchiveError, match="does not match"):
        service.validate_candidate(changed, metadata)
    assert cipher.decryptions == [manifest]


def test_empty_or_oversized_ciphertext_fails_before_decrypting(checkpoint, monkeypatch):
    metadata, _, cipher, _, service, bundle = checkpoint
    monkeypatch.setattr(archive, "MAX_ARTIFACT_BYTES", len(bundle.artifacts.keys))
    for artifact in (b"", bundle.artifacts.keys + b"+"):
        invalid = replace(bundle, artifacts=replace(bundle.artifacts, keys=artifact))
        with pytest.raises(ArchiveError, match="invalid type or size"):
            service.validate_candidate(invalid, metadata)
    assert cipher.decryptions == []


def test_archive_refuses_overwrite_and_incomplete_directory(checkpoint, tmp_path):
    *_, bundle = checkpoint
    target = tmp_path / "bundle"
    write_bundle(target, bundle)
    with pytest.raises(ArchiveError, match="new archive directory"):
        write_bundle(target, bundle)
    assert read_bundle(target) == bundle

    (target / "COMPLETE").unlink()
    with pytest.raises(ArchiveError, match="complete archive directory"):
        read_bundle(target)


def test_readback_failure_does_not_publish_a_directory(checkpoint, monkeypatch, tmp_path):
    *_, bundle = checkpoint
    read_regular = archive._read_regular

    def altered_read(path, limit):
        data = read_regular(path, limit)
        return data[::-1] if path.name == "keys.age" else data

    monkeypatch.setattr(archive, "_read_regular", altered_read)
    with pytest.raises(ArchiveError, match="read-back verification failed"):
        write_bundle(tmp_path / "bundle", bundle)
    assert list(tmp_path.iterdir()) == []


def test_version_inventory_is_frozen_and_rejects_boolean_numbers(checkpoint):
    metadata, *_ = checkpoint
    versions = {"pvm": "1"}
    copied = replace(metadata, tool_versions=versions)
    versions["pvm"] = "2"
    assert copied.tool_versions["pvm"] == "1"
    with pytest.raises(ArchiveError, match="Invalid archive epoch"):
        replace(metadata, writer_epoch=True)


def test_external_adapters_pass_only_public_values_and_paths_on_argv(monkeypatch, tmp_path):
    outcomes = []

    def run(args, **kwargs):
        assert kwargs["stderr"] == subprocess.DEVNULL
        outcomes.append((args, kwargs))
        if args[0] == "synthetic-age":
            return subprocess.CompletedProcess(args, 0, stdout=b"synthetic tool output")
        path = Path(args[args.index("-m") + 1])
        assert path.read_bytes() == b"encrypted manifest"
        signature = Path(args[args.index("-x") + 1])
        if "-S" in args:
            signature.write_bytes(b"detached signature")
        else:
            assert signature.read_bytes() == b"detached signature"
        return subprocess.CompletedProcess(args, 0, stdout=b"")

    monkeypatch.setattr(subprocess, "run", run)
    identity = tmp_path / "synthetic-identity.path"
    signer_path = tmp_path / "synthetic-signing-key.path"
    public_recipient = "age1" + "a" * 58
    public_key = "A" * 56
    cipher = AgeCipher(
        recipients=[public_recipient], identity_file=identity, executable="synthetic-age",
    )
    assert cipher.encrypt(b"secret payload") == b"synthetic tool output"
    assert cipher.decrypt(b"ciphertext") == b"synthetic tool output"
    signer = MinisignSigner(
        signer_path, read_passphrase=lambda: b"synthetic passphrase", executable="synthetic-minisign",
    )
    verifier = MinisignVerifier(public_key, executable="synthetic-minisign")
    assert verifier.verify(b"encrypted manifest", signer.sign(b"encrypted manifest"))
    assert outcomes[0][0] == ["synthetic-age", "--encrypt", f"--recipient={public_recipient}"]
    assert outcomes[0][1]["input"] == b"secret payload"
    assert outcomes[1][0] == ["synthetic-age", "--decrypt", f"--identity={identity}"]
    assert outcomes[2][0][1:4] == ["-S", "-s", str(signer_path)]
    assert outcomes[2][1]["input"] == b"synthetic passphrase\n"
    assert all("synthetic passphrase" not in argument for argument in outcomes[2][0])
    assert outcomes[3][0][1:5] == ["-V", "-q", "-P", public_key]


def test_external_command_errors_drop_child_command_and_output(monkeypatch):
    def fail(*args, **kwargs):
        raise subprocess.CalledProcessError(1, "sensitive path", stderr=b"sensitive output")

    monkeypatch.setattr(subprocess, "run", fail)
    cipher = AgeCipher(recipients=["age1" + "a" * 58])
    with pytest.raises(ArchiveError, match="^Archive cryptography command failed[.]$"):
        cipher.encrypt(b"synthetic payload")
