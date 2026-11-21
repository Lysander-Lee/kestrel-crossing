"""Read-only preflight of isolated simulator backup candidates."""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from ..domain import Checkpoint
from .archive import ArchiveBundle, ArchiveError, BackupArchive, BackupMetadata
from .storage import Workspace


def _read_document(data: bytes) -> dict:
    def unique_keys(pairs):
        result = {}
        for name, value in pairs:
            if name in result:
                raise ArchiveError("Candidate contains duplicate inventory entries.")
            result[name] = value
        return result

    try:
        document = json.loads(data, object_pairs_hook=unique_keys)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ArchiveError("Candidate inventory is not valid JSON.") from error
    if not isinstance(document, dict):
        raise ArchiveError("Candidate inventory is not an object.")
    return document


def inspect_fixture_candidate(
    workspace: Workspace,
    archive: BackupArchive,
    bundle: ArchiveBundle,
    expected: BackupMetadata,
) -> Checkpoint:
    """Verify an archive, then bind its fixture inventories to a handoff checkpoint."""
    payloads = archive.validate_candidate(bundle, expected)
    state = _read_document(payloads.state)
    keys = _read_document(payloads.keys)
    if set(state) != set(expected.state_versions) or set(keys) != set(expected.key_versions):
        raise ArchiveError("Candidate references differ from the verified manifest.")
    for scope, wanted in expected.state_versions.items():
        observed = state[scope]
        if not isinstance(observed, dict) or observed.get("lineage") != wanted.lineage or (
            type(observed.get("serial")) is not int or observed["serial"] != wanted.serial
        ):
            raise ArchiveError("Candidate State lineage or serial does not match.")
    for logical_id, version in expected.key_versions.items():
        entry = keys[logical_id]
        if (
            not isinstance(entry, dict) or entry.get("status") != "active"
            or type(entry.get("version")) is not int or entry["version"] != version
        ):
            raise ArchiveError("Candidate credential version is inactive or does not match.")

    with TemporaryDirectory(prefix="pvm-candidate-") as root:
        candidate = Path(root) / "workspace.sqlite3"
        candidate.write_bytes(payloads.database)
        database = workspace.inspect_snapshot(candidate)
        if database["schema"] != [expected.db_revision]:
            raise ArchiveError("Candidate database revision does not match the verified manifest.")
        if (
            type(database["writer_epoch"]) is not int
            or database["writer_epoch"] != expected.writer_epoch
            or not isinstance(database["writer_device"], str)
            or not database["writer_device"]
        ):
            raise ArchiveError("Candidate database authority epoch does not match the verified manifest.")
        if database["unresolved_operations"]:
            raise ArchiveError("Candidate database contains unresolved operations.")

    return Checkpoint(
        expected.project_id, expected.writer_epoch, expected.checkpoint_seq, sha256(bundle.manifest).hexdigest(),
    )
