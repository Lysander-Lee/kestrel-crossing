import json
import subprocess
import sys
from pathlib import Path

import pytest

from pvm.adapters.offline import FakeProvider
from pvm.adapters.fencing import FencedWorkspace
from pvm.adapters.storage import Workspace, WorkspaceBusyError
from pvm.cli import main
from pvm.handoff import Checkpoint, Handoff

PROJECT = "offline-project"
SOURCE = "source-fixture"
TARGET = "target-fixture"
RESOURCE = "node-fixture"
DESIRED = {
    "enabled": True,
    "peers": ["peer-fixture"],
    "endpoint": "node.example.test:51820",
    "identity": "public-fixture",
}


def cli_args(workspace: Workspace, *args: str, device: str = SOURCE) -> list[str]:
    return ["--workspace", str(workspace.root), "--device", device, *args]


def run_cli(workspace: Workspace, *args: str, device: str = SOURCE) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", "-m", "pvm", *cli_args(workspace, *args, device=device)],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def succeeded(result: subprocess.CompletedProcess[str]) -> dict:
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def refused(result: subprocess.CompletedProcess[str]) -> None:
    assert result.returncode == 2, (result.stdout, result.stderr)
    assert result.stderr.startswith("pvm: "), result.stderr
    assert not result.stdout


@pytest.fixture
def source(tmp_path: Path) -> Workspace:
    workspace = Workspace(tmp_path / "source")
    assert succeeded(run_cli(workspace, "init")) == {"device": SOURCE, "epoch": 1}
    return workspace


@pytest.fixture
def changes(tmp_path: Path) -> tuple[str, ...]:
    config = tmp_path / "desired.json"
    config.write_text(json.dumps(DESIRED), encoding="utf-8")
    return ("desired", RESOURCE, str(config), "--previous", "0")


@pytest.fixture
def authority(tmp_path: Path) -> tuple[Workspace, Checkpoint, Handoff]:
    ledger = Workspace(tmp_path / "authority")
    ledger.initialize()
    checkpoint = Checkpoint(PROJECT, 1, 1, "1" * 64)
    # A simulated receipt exercises handoff sequencing without relying on real keys.
    handoff = Handoff(ledger, lambda payload, signature: signature == b"fixture:" + payload)
    handoff.establish(checkpoint, SOURCE)
    return ledger, checkpoint, handoff


def bind(workspace: Workspace, ledger: Workspace, *, device: str = SOURCE) -> subprocess.CompletedProcess[str]:
    return run_cli(workspace, "bind-authority", "--ledger", str(ledger.root), "--project", PROJECT, device=device)


def test_interrupted_binding_blocks_writes_until_same_binding_is_completed(source, authority, changes, monkeypatch):
    ledger, _, _ = authority
    workspace = FencedWorkspace(source, SOURCE)
    original = Workspace.transaction

    def interrupted(self):
        if self.root == ledger.root:
            raise OSError("simulated failure after external binding publication")
        return original(self)

    with monkeypatch.context() as patch:
        patch.setattr(Workspace, "transaction", interrupted)
        with pytest.raises(OSError, match="simulated failure"):
            workspace.bind(ledger.root, PROJECT)

    assert workspace.binding_file.is_file()
    refused(run_cli(source, *changes))
    succeeded(bind(source, ledger))
    succeeded(run_cli(source, *changes))


def test_retired_source_cannot_mutate_a_restored_pre_enrollment_database(
    tmp_path: Path, source: Workspace, changes: tuple[str, ...], authority: tuple[Workspace, Checkpoint, Handoff],
) -> None:
    ledger, checkpoint, handoff = authority
    old_snapshot = tmp_path / "pre-enrollment.sqlite3"
    succeeded(run_cli(source, "snapshot", str(old_snapshot)))
    succeeded(bind(source, ledger))
    assert succeeded(run_cli(source, *changes))["revision"] == 1
    handoff.retire(checkpoint, SOURCE, TARGET, operations_drained=True)

    restored = old_snapshot.read_bytes()
    source.database.write_bytes(restored)
    unexpected_snapshot = tmp_path / "unauthorized.sqlite3"
    for args in (changes, ("seed-provider", RESOURCE, "region-fixture"), ("snapshot", str(unexpected_snapshot))):
        refused(run_cli(source, *args))
        assert source.database.read_bytes() == restored
    refused(bind(source, ledger))
    assert source.database.read_bytes() == restored
    assert not FakeProvider(source.root).path.exists()
    assert not unexpected_snapshot.exists()

    status = succeeded(run_cli(source, "status"))
    assert status["authority"] == {"device": SOURCE, "epoch": 1}
    assert status["desired"] == []
    assert source.database.read_bytes() == restored


@pytest.mark.parametrize("failure", ["missing", "wrong-epoch"])
def test_bound_cli_rejects_unavailable_or_mismatched_ledger(
    source: Workspace, changes: tuple[str, ...], authority: tuple[Workspace, Checkpoint, Handoff], failure: str,
) -> None:
    ledger, _, _ = authority
    succeeded(bind(source, ledger))
    if failure == "missing":
        ledger.database.rename(ledger.root / "unavailable.sqlite3")
    else:
        with ledger.writer(), ledger.transaction() as repo:
            state = repo.get("fence", PROJECT)
            assert state is not None
            repo.put("fence", PROJECT, {**state, "epoch": 2})

    saved = source.database.read_bytes()
    refused(run_cli(source, *changes))
    assert source.database.read_bytes() == saved
    assert succeeded(run_cli(source, "status"))["desired"] == []


@pytest.mark.parametrize("failure", ["missing", "malformed"])
def test_post_enrollment_snapshot_requires_valid_external_link(
    tmp_path: Path, source: Workspace, changes: tuple[str, ...],
    authority: tuple[Workspace, Checkpoint, Handoff], failure: str,
) -> None:
    ledger, _, _ = authority
    succeeded(bind(source, ledger))
    enrolled_snapshot = tmp_path / "post-enrollment.sqlite3"
    succeeded(run_cli(source, "snapshot", str(enrolled_snapshot)))
    external_link = source.root.with_name(f".{source.root.name}.pvm-fence.json")
    if failure == "missing":
        external_link.unlink()
    else:
        external_link.write_text("{incomplete", encoding="utf-8")
    restored = enrolled_snapshot.read_bytes()
    source.database.write_bytes(restored)

    refused(run_cli(source, *changes))
    assert source.database.read_bytes() == restored
    assert succeeded(run_cli(source, "status"))["desired"] == []
    assert source.database.read_bytes() == restored


def test_retirement_cannot_take_ledger_lock_during_cli_adapter_write(
    source: Workspace, authority: tuple[Workspace, Checkpoint, Handoff], monkeypatch: pytest.MonkeyPatch,
) -> None:
    ledger, checkpoint, handoff = authority
    succeeded(bind(source, ledger))
    apply = FakeProvider.apply

    def try_retirement(provider: FakeProvider, resource: str, expected: dict, *, operation_id: str) -> None:
        with pytest.raises(WorkspaceBusyError, match="writer owns the workspace lock"):
            handoff.retire(checkpoint, SOURCE, TARGET, operations_drained=True)
        apply(provider, resource, expected, operation_id=operation_id)

    monkeypatch.setattr(FakeProvider, "apply", try_retirement)
    assert main(cli_args(source, "seed-provider", RESOURCE, "region-fixture")) == 0
    ticket = handoff.retire(checkpoint, SOURCE, TARGET, operations_drained=True)
    assert ticket.source_device == SOURCE
    assert not handoff.permits_write(PROJECT, SOURCE, 1)


def test_active_receiver_can_bind_and_write_with_prepared_epoch(
    tmp_path: Path, source: Workspace, changes: tuple[str, ...], authority: tuple[Workspace, Checkpoint, Handoff],
) -> None:
    ledger, checkpoint, handoff = authority
    succeeded(bind(source, ledger))
    ticket = handoff.retire(checkpoint, SOURCE, TARGET, operations_drained=True)
    handoff.stage(ticket, b"fixture:" + ticket.signed_bytes(), candidate=checkpoint, device=TARGET)
    receiver = Workspace(tmp_path / "receiver")
    receiver.initialize()
    # Model a candidate already prepared at the receiver's epoch.
    with receiver.writer(), receiver.transaction() as repo:
        repo.put("workspace", "authority", {"device": TARGET, "epoch": ticket.target_epoch})

    refused(bind(receiver, ledger, device=TARGET))
    assert handoff.activate(ticket, activated_manifest=checkpoint.manifest_digest, device=TARGET) == "activated"
    succeeded(bind(receiver, ledger, device=TARGET))
    assert succeeded(run_cli(receiver, *changes, device=TARGET))["revision"] == 1

    receiver_snapshot = tmp_path / "receiver.sqlite3"
    succeeded(run_cli(receiver, "snapshot", str(receiver_snapshot), device=TARGET))
    duplicate = Workspace(tmp_path / "duplicate")
    duplicate.root.mkdir()
    saved = receiver_snapshot.read_bytes()
    duplicate.database.write_bytes(saved)
    refused(bind(duplicate, ledger, device=TARGET))
    assert duplicate.database.read_bytes() == saved
