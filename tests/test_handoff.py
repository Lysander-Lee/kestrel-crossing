from dataclasses import replace

import pytest

from pvm.adapters.storage import Workspace
from pvm.application import WorkflowError
from pvm.handoff import Checkpoint, Handoff


@pytest.fixture
def handoff(tmp_path):
    authority = Workspace(tmp_path / "non-restored-authority")
    authority.initialize()
    checkpoint = Checkpoint("offline-project", 1, 12, "1" * 64)
    # A simulated, independently issued receipt. No key material is used.
    issued = set()
    handover = Handoff(authority, lambda payload, signature: (payload, signature) in issued)
    handover.establish(checkpoint, "windows-fixture")
    return authority, checkpoint, handover, issued


def test_retired_and_pending_source_cannot_write_after_restart(handoff):
    authority, checkpoint, handover, issued = handoff
    source, target = "windows-fixture", "mac-fixture"
    with pytest.raises(WorkflowError, match="unresolved"):
        handover.retire(checkpoint, source, target, operations_drained=False)
    assert handover.permits_write(checkpoint.project, source, 1)
    ticket = handover.retire(checkpoint, source, target, operations_drained=True)
    issued.add((ticket.signed_bytes(), b"test-receipt"))
    assert not handover.permits_write(checkpoint.project, source, 1)

    reopened = Handoff(Workspace(authority.root), handover.verify_handoff)
    assert reopened.retire(checkpoint, source, target, operations_drained=True) == ticket
    assert reopened.stage(ticket, b"test-receipt", candidate=checkpoint, device=target) == "pending"
    assert not reopened.permits_write(checkpoint.project, target, 2)
    with pytest.raises(WorkflowError, match="manifest"):
        reopened.activate(ticket, activated_manifest="2" * 64, device=target)
    assert reopened.activate(ticket, activated_manifest=checkpoint.manifest_digest, device=target) == "activated"
    assert reopened.stage(ticket, b"test-receipt", candidate=checkpoint, device=target) == "activated"
    assert not reopened.permits_write(checkpoint.project, source, 1)
    assert reopened.permits_write(checkpoint.project, target, 2)


def test_handoff_rejects_forged_binding_substitution_and_old_replay(handoff):
    _, checkpoint, handover, issued = handoff
    source, target = "windows-fixture", "mac-fixture"
    ticket = handover.retire(checkpoint, source, target, operations_drained=True)
    with pytest.raises(WorkflowError, match="signature"):
        handover.stage(ticket, b"archive-role", candidate=checkpoint, device=target)
    issued.add((ticket.signed_bytes(), b"handoff-role"))
    with pytest.raises(WorkflowError, match="candidate"):
        handover.stage(ticket, b"handoff-role", candidate=replace(checkpoint, sequence=11), device=target)
    with pytest.raises(WorkflowError, match="stale or unbound"):
        handover.activate(ticket.__class__(
            checkpoint, source, target, 2, "replacement",
        ), activated_manifest=checkpoint.manifest_digest, device=target)
    handover.stage(ticket, b"handoff-role", candidate=checkpoint, device=target)
    handover.activate(ticket, activated_manifest=checkpoint.manifest_digest, device=target)
    with pytest.raises(WorkflowError, match="checkpoint"):
        handover.retire(replace(checkpoint, epoch=2), target, "next-device", operations_drained=True)
    fresh = replace(checkpoint, epoch=2, sequence=13, manifest_digest="2" * 64)
    handover.record_checkpoint(fresh, target)
    handover.retire(fresh, target, "next-device", operations_drained=True)
    with pytest.raises(WorkflowError, match="stale"):
        handover.stage(ticket, b"handoff-role", candidate=checkpoint, device=target)
