"""Bind local CLI writes to a handoff ledger outside the workspace snapshot."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile

from ..domain import validate_resource
from .storage import ReadOnlyRepository, Workspace

_BINDING_KEY = "external_write_fence"
_BINDING_LIMIT = 16_384


class WriteFenceError(RuntimeError):
    """The workspace cannot prove current write authority."""


class FencedWorkspace:
    """Take the workspace lock first and hold the ledger lock through the write."""

    def __init__(self, workspace: Workspace, device: str):
        self._workspace = workspace
        self._device = device
        self.binding_file = workspace.root.with_name(f".{workspace.root.name}.pvm-fence.json")

    def transaction(self):
        return self._workspace.transaction()

    def reader(self):
        return self._workspace.reader()

    def _read_binding(self) -> dict | None:
        try:
            with self.binding_file.open("rb") as handle:
                raw = handle.read(_BINDING_LIMIT + 1)
        except FileNotFoundError:
            return None
        if len(raw) > _BINDING_LIMIT:
            raise WriteFenceError("write fence binding is too large")
        try:
            binding = json.loads(raw)
            if not isinstance(binding, dict) or set(binding) != {"ledger", "project", "device"}:
                raise ValueError("unexpected binding fields")
            validate_resource(binding["project"])
            validate_resource(binding["device"])
            ledger = Path(binding["ledger"])
            if not ledger.is_absolute():
                raise ValueError("ledger path must be absolute")
        except (TypeError, ValueError) as error:
            raise WriteFenceError("write fence binding is invalid") from error
        return binding

    def is_bound(self) -> bool:
        # Do not reinitialize a fenced workspace whose database was removed.
        return self._read_binding() is not None

    def _ledger(self, path: Path) -> Workspace:
        ledger = Workspace(path)
        root = self._workspace.root
        if ledger.root.is_relative_to(root) or root.is_relative_to(ledger.root):
            raise WriteFenceError("the authority ledger must be outside the workspace")
        ledger.validate_schema()
        return ledger

    def _check(
        self, ledger: Workspace, binding: dict, authority: dict | None, *, enroll: bool = False,
    ) -> dict | None:
        if authority is None or authority.get("device") != self._device or binding["device"] != self._device:
            raise WriteFenceError("device does not hold write authority for this workspace")
        epoch = authority.get("epoch")
        if type(epoch) is not int or epoch < 1:
            raise WriteFenceError("workspace has an invalid write epoch")
        with ledger.reader() as repo:
            fence = repo.get("fence", binding["project"])
            assigned = repo.get("fence_workspace", binding["project"])
        if (
            not isinstance(fence, dict)
            or type(fence.get("epoch")) is not int
            or (fence.get("phase"), fence.get("device"), fence.get("epoch")) != ("active", self._device, epoch)
        ):
            raise WriteFenceError("handoff ledger does not authorize this workspace, device and epoch")
        expected = {"workspace": str(self._workspace.root), "device": self._device, "epoch": epoch}
        if assigned == expected:
            return None
        has_previous_epoch = (
            isinstance(assigned, dict) and type(assigned.get("epoch")) is int and assigned["epoch"] < epoch
        )
        if not enroll or (assigned is not None and not has_previous_epoch):
            raise WriteFenceError("handoff ledger is bound to a different active workspace")
        return expected

    def inspect_write_access(self, repo: ReadOnlyRepository, authority: dict | None) -> str:
        """Report observed write eligibility without taking either writer lock."""
        if authority is None or authority.get("device") != self._device:
            return "blocked"
        if type(authority.get("epoch")) is not int or authority["epoch"] < 1:
            return "blocked"
        try:
            if self.binding_file.is_symlink():
                return "unknown"
            binding = self._read_binding()
        except (WriteFenceError, RecursionError):
            return "blocked"
        except OSError:
            return "unknown"
        marker = repo.get("workspace", _BINDING_KEY)
        if binding is None:
            return "unbound" if marker is None else "blocked"
        if marker != binding:
            return "blocked"
        try:
            ledger_path = Path(binding["ledger"])
            if ledger_path.drive.startswith("\\\\") or ledger_path.is_symlink():
                return "unknown"
            ledger_path = ledger_path.resolve()
            if (
                ledger_path.drive.startswith("\\\\")
                or (ledger_path / self._workspace.database.name).is_symlink()
            ):
                return "unknown"
            ledger = self._ledger(ledger_path)
            self._check(ledger, binding, authority)
        except WriteFenceError:
            return "blocked"
        except (OSError, ValueError, RuntimeError, sqlite3.Error):
            return "unknown"
        return "eligible"

    @contextmanager
    def writer(self):
        with self._workspace.writer():
            binding = self._read_binding()
            with self._workspace.reader() as repo:
                authority = repo.get("workspace", "authority")
                marker = repo.get("workspace", _BINDING_KEY)
            if binding is None:
                if marker is not None:
                    raise WriteFenceError("required external write fence binding is missing")
                yield
                return
            ledger = self._ledger(Path(binding["ledger"]))
            with ledger.writer():
                ledger.validate_schema()
                self._check(ledger, binding, authority)
                if marker != binding:
                    raise WriteFenceError("workspace and external write fence bindings disagree; verify and rebind")
                yield

    def bind(self, ledger_path: Path, project: str) -> dict:
        validate_resource(project)
        validate_resource(self._device)
        ledger = self._ledger(ledger_path)
        binding = {"ledger": str(ledger.root), "project": project, "device": self._device}
        with self._workspace.writer(), ledger.writer():
            ledger.validate_schema()
            current = self._read_binding()
            if current is not None and current != binding:
                raise WriteFenceError("workspace already has a different write fence binding")
            with self._workspace.reader() as repo:
                marker = repo.get("workspace", _BINDING_KEY)
                authority = repo.get("workspace", "authority")
            if marker is not None and marker != binding:
                raise WriteFenceError("workspace already records a different write fence binding")
            assignment = self._check(ledger, binding, authority, enroll=True)
            if current is None:
                self._publish(binding)
            if assignment is not None:
                with ledger.transaction() as repo:
                    repo.put("fence_workspace", project, assignment)
            if marker is None:
                with self._workspace.transaction() as repo:
                    repo.put("workspace", _BINDING_KEY, binding)
        return {"state": "bound", "project": project, "device": self._device}

    def _publish(self, binding: dict) -> None:
        with NamedTemporaryFile(dir=self.binding_file.parent, prefix=".pvm-fence-", delete=False) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(json.dumps(binding, sort_keys=True).encode("utf-8"))
                stream.flush()
                os.fsync(stream.fileno())
                stream.close()
                os.link(temporary, self.binding_file)
            finally:
                stream.close()
                temporary.unlink(missing_ok=True)
