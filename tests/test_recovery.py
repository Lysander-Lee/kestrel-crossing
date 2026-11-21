import hashlib
import json

import pytest

from pvm.adapters.archive import ArchiveError, BackupArchive, BackupMetadata, BackupPayloads, StateVersion
from pvm.adapters.recovery import inspect_fixture_candidate
from pvm.adapters.storage import Workspace
from pvm.handoff import Handoff


class TestDouble:
    """Deterministic fixture harness for archive sequencing."""

    __test__ = False

    def encrypt(self, plaintext):
        return b"fixture:" + plaintext

    def decrypt(self, ciphertext):
        return ciphertext.removeprefix(b"fixture:")

    def sign(self, ciphertext):
        return hashlib.sha256(ciphertext).digest()

    def verify(self, ciphertext, signature):
        return self.sign(ciphertext) == signature


def test_archive_candidate_and_handoff_use_the_same_verified_checkpoint(tmp_path):
    workspace = Workspace(tmp_path / "active")
    workspace.initialize()
    with workspace.writer(), workspace.transaction() as repo:
        repo.put("workspace", "authority", {"device": "source", "epoch": 1})
    database = tmp_path / "snapshot.sqlite3"
    workspace.backup_database(database)
    metadata = BackupMetadata(
        "offline-project", "fixture-bundle", 1, 1, "0001_workspace", "fixture/1",
        {"terraform": "fixture"}, {"scope": StateVersion("fixture-lineage", 7)}, {"fixture-key": 4},
    )
    crypto = TestDouble()
    archive = BackupArchive(crypto, crypto, crypto)
    payloads = BackupPayloads(
        database.read_bytes(),
        json.dumps({"scope": {"lineage": "fixture-lineage", "serial": 7}}).encode(),
        json.dumps({"fixture-key": {"version": 4, "status": "active"}}).encode(),
    )
    bundle = archive.create(metadata, payloads)
    ledger = Workspace(tmp_path / "authority")
    ledger.initialize()
    handoff = Handoff(ledger, lambda message, signature: signature == b"issued:" + message)
    checkpoint = inspect_fixture_candidate(workspace, archive, bundle, metadata)
    handoff.establish(checkpoint, "source")
    ticket = handoff.retire(checkpoint, "source", "target", operations_drained=True)
    verified_checkpoint = inspect_fixture_candidate(workspace, archive, bundle, metadata)
    handoff.stage(ticket, b"issued:" + ticket.signed_bytes(), candidate=verified_checkpoint, device="target")
    assert handoff.activate(ticket, activated_manifest=verified_checkpoint.manifest_digest, device="target") == "activated"

    revoked_payloads = BackupPayloads(payloads.database, payloads.state, b'{"fixture-key":{"version":4,"status":"revoked"}}')
    with pytest.raises(ArchiveError, match="inactive"):
        inspect_fixture_candidate(workspace, archive, archive.create(metadata, revoked_payloads), metadata)
    with workspace.transaction() as repo:
        assert repo.get("workspace", "authority") == {"device": "source", "epoch": 1}

    for label, authority, unresolved, failure in (
        ("stale", {"device": "source", "epoch": 2}, False, "authority epoch"),
        ("empty", None, False, "authority epoch"),
        ("boolean-epoch", {"device": "source", "epoch": True}, False, "authority epoch"),
        ("object-device", {"device": {"name": "source"}, "epoch": 1}, False, "authority epoch"),
        ("unknown-write", {"device": "source", "epoch": 1}, True, "unresolved"),
    ):
        other = Workspace(tmp_path / label)
        other.initialize()
        with other.transaction() as repo:
            if authority:
                repo.put("workspace", "authority", authority)
            if unresolved:
                repo.put("job", "unknown", {"state": "paused"})
        other_snapshot = tmp_path / f"{label}.sqlite3"
        other.backup_database(other_snapshot)
        candidate = archive.create(metadata, BackupPayloads(
            other_snapshot.read_bytes(), payloads.state, payloads.keys,
        ))
        with pytest.raises(ArchiveError, match=failure):
            inspect_fixture_candidate(workspace, archive, candidate, metadata)
