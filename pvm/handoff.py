"""Single-writer handoff laboratory, with a ledger separate from candidate data."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass

from .application import WorkflowError, WorkspacePort
from .domain import Checkpoint, validate_resource


@dataclass(frozen=True)
class HandoffTicket:
    checkpoint: Checkpoint
    source_device: str
    target_device: str
    target_epoch: int
    nonce: str

    def __post_init__(self) -> None:
        for label in (self.source_device, self.target_device, self.nonce):
            validate_resource(label)
        if self.source_device == self.target_device or (
            type(self.target_epoch) is not int or self.target_epoch != self.checkpoint.epoch + 1
        ):
            raise ValueError("handoff requires a different device and the next epoch")

    def signed_bytes(self) -> bytes:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode("utf-8")


class Handoff:
    """Exercise split-site fencing against an independent, non-restored test ledger."""

    def __init__(self, ledger: WorkspacePort, verify_handoff: Callable[[bytes, bytes], bool]):
        self.ledger = ledger
        self.verify_handoff = verify_handoff

    def establish(self, checkpoint: Checkpoint, device: str) -> None:
        validate_resource(device)
        with self.ledger.writer(), self.ledger.transaction() as repo:
            if repo.get("fence", checkpoint.project) is not None:
                raise WorkflowError("authority already established")
            repo.put("fence", checkpoint.project, {
                "checkpoint": asdict(checkpoint), "device": device, "epoch": checkpoint.epoch, "phase": "active",
                "last_sequence": checkpoint.sequence,
            })

    def record_checkpoint(self, checkpoint: Checkpoint, device: str) -> None:
        with self.ledger.writer(), self.ledger.transaction() as repo:
            current = repo.get("fence", checkpoint.project)
            if (
                current is None
                or (current["device"], current["epoch"], current["phase"]) != (device, checkpoint.epoch, "active")
                or checkpoint.sequence <= current["last_sequence"]
            ):
                raise WorkflowError("checkpoint is stale or device is not active")
            repo.put("fence", checkpoint.project, {
                **current, "checkpoint": asdict(checkpoint), "last_sequence": checkpoint.sequence,
            })

    def permits_write(self, project: str, device: str, epoch: int) -> bool:
        with self.ledger.transaction() as repo:
            current = repo.get("fence", project)
            return bool(
                current and (current["device"], current["epoch"], current["phase"]) == (device, epoch, "active")
            )

    def retire(self, checkpoint: Checkpoint, source: str, target: str, *, operations_drained: bool) -> HandoffTicket:
        if operations_drained is not True:
            raise WorkflowError("unresolved operations block handoff")
        proposed = HandoffTicket(checkpoint, source, target, checkpoint.epoch + 1, uuid.uuid4().hex)
        with self.ledger.writer(), self.ledger.transaction() as repo:
            current = repo.get("fence", checkpoint.project)
            if (
                current is None
                or (current["device"], current["epoch"], current["checkpoint"]) != (
                    source, checkpoint.epoch, asdict(checkpoint),
                )
            ):
                raise WorkflowError("checkpoint or source authority no longer matches")
            if current["phase"] == "retired":
                # A restart may resume the previously recorded, exact binding.
                proposed = HandoffTicket(checkpoint, source, target, proposed.target_epoch, current["ticket"]["nonce"])
                if current["ticket"] == asdict(proposed):
                    return proposed
            if current["phase"] != "active":
                raise WorkflowError("handoff already owns this source authority")
            repo.put("fence", checkpoint.project, {**current, "phase": "retired", "ticket": asdict(proposed)})
        return proposed

    def stage(self, ticket: HandoffTicket, signature: bytes, *, candidate: Checkpoint, device: str) -> str:
        if self.verify_handoff(ticket.signed_bytes(), signature) is not True:
            raise WorkflowError("invalid handoff signature")
        if device != ticket.target_device or candidate != ticket.checkpoint:
            raise WorkflowError("handoff candidate or target binding does not match")
        project = ticket.checkpoint.project
        with self.ledger.writer(), self.ledger.transaction() as repo:
            current = repo.get("fence", project)
            if current is None or current.get("ticket") != asdict(ticket):
                raise WorkflowError("handoff is stale or was not authorized for this candidate")
            if current["phase"] == "active" and current["epoch"] == ticket.target_epoch:
                return "activated"
            if current["phase"] not in {"retired", "pending"}:
                raise WorkflowError("cannot stage handoff from this authority state")
            repo.put("fence", project, {**current, "phase": "pending"})
        return "pending"

    def activate(self, ticket: HandoffTicket, *, activated_manifest: str, device: str) -> str:
        project = ticket.checkpoint.project
        if (device, activated_manifest) != (ticket.target_device, ticket.checkpoint.manifest_digest):
            raise WorkflowError("activated manifest or device does not match the staged candidate")
        with self.ledger.writer(), self.ledger.transaction() as repo:
            current = repo.get("fence", project)
            if current is None or current.get("ticket") != asdict(ticket):
                raise WorkflowError("handoff is stale or unbound")
            if current["phase"] == "active" and current["epoch"] == ticket.target_epoch:
                return "activated"
            if current["phase"] != "pending":
                raise WorkflowError("handoff has not been staged")
            repo.put("fence", project, {
                **current, "phase": "active", "checkpoint": None,
                "epoch": ticket.target_epoch, "device": device,
            })
        return "activated"
