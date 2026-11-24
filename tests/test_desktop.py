from collections.abc import Iterator
from pathlib import Path, PureWindowsPath

import pytest

from pvm.adapters.offline import FakeBackend
from pvm.adapters.storage import Workspace
from pvm.application import Manager

tk = pytest.importorskip("tkinter")

from pvm.desktop import Desktop
from pvm.desktop_data import DesktopWorkspaceError, load_workspace


@pytest.fixture(scope="module")
def tk_root() -> Iterator[tk.Tk]:
    try:
        root = tk.Tk()
    except tk.TclError as error:
        if "no display name" in str(error):
            pytest.skip("Tk requires a display to exercise the desktop")
        raise

    root.withdraw()
    try:
        yield root
    finally:
        root.destroy()


@pytest.fixture
def desktop_root(tk_root: tk.Tk) -> Iterator[tk.Tk]:
    yield tk_root
    for child in tk_root.winfo_children():
        child.destroy()


def test_demo_renders_nodes_and_plan_details(desktop_root: tk.Tk) -> None:
    desktop = Desktop(desktop_root)
    desktop.show("workspace")
    assert desktop.tables["jobs"].get_children()
    desktop.show("nodes")
    assert desktop.tables["nodes"].get_children()
    desktop.show("plans")
    plans = desktop.tables["plans"]
    first, second = plans.get_children()
    assert plans.selection() == (first,)
    assert "demo-laptop" in desktop.plan_detail.get("1.0", "end-1c")

    plans.selection_set(second)
    desktop_root.update()
    detail = desktop.plan_detail.get("1.0", "end-1c")
    assert "已验证执行后的状态" in detail
    assert str(desktop.plan_detail.cget("state")) == "disabled"


def test_unc_workspace_is_rejected_before_resolution(desktop_root: tk.Tk, monkeypatch) -> None:
    if not isinstance(Path.cwd(), PureWindowsPath):
        pytest.skip("Windows UNC paths")
    candidate = Path(r"\\example.invalid\share\workspace")
    resolve = type(candidate).resolve

    def refuse_network_resolution(path, *args, **kwargs):
        if path == candidate:
            pytest.fail("The UNC path must be rejected before resolution")
        return resolve(path, *args, **kwargs)

    desktop = Desktop(desktop_root)
    with monkeypatch.context() as patch:
        patch.setattr(type(candidate), "resolve", refuse_network_resolution)
        with pytest.raises(DesktopWorkspaceError, match="本地"):
            load_workspace(candidate, device="viewer-fixture")
        assert desktop.open_workspace(candidate) is False
    assert desktop.path is None


def test_missing_workspace_is_not_created_and_can_be_opened_after_initialization(
    desktop_root: tk.Tk, tmp_path: Path,
) -> None:
    path = tmp_path / "uninitialized"
    desktop = Desktop(desktop_root, device="viewer-fixture")

    assert desktop.open_workspace(path) is False
    assert not path.exists()

    workspace = Workspace(path)
    workspace.initialize()
    manager = Manager(
        workspace, FakeBackend(path, fault="reply_lost"),
        device="writer-fixture", clock=lambda: 1000,
    )
    manager.initialize()
    manager.set_desired("node-fixture", {
        "enabled": True,
        "peers": ["peer-fixture"],
        "endpoint": "node.example.test:51820",
        "identity": "public-fixture",
    }, previous=0)
    plan = manager.plan("node-fixture")
    assert plan is not None
    assert manager.execute(plan["id"])["state"] == "paused"

    sidecars = {f"{workspace.database.name}-wal", f"{workspace.database.name}-shm"}

    def workspace_files() -> dict[str, bytes]:
        return {file.name: file.read_bytes() for file in path.iterdir() if file.name not in sidecars}

    before = workspace_files()
    with workspace.writer():
        assert desktop.open_workspace(path) is True
        desktop.refresh()
        desktop_root.update()

    assert desktop.data["access"] == "blocked"
    jobs = desktop.tables["jobs"]
    job_row, = jobs.get_children()
    assert jobs.set(job_row, "state") == "已暂停"
    assert jobs.set(job_row, "reason") == "执行结果未知"
    desktop.show("nodes")
    nodes = desktop.tables["nodes"]
    node_row, = nodes.get_children()
    assert nodes.set(node_row, "endpoint") == "node.example.test:51820"
    desktop.show("plans")
    plans = desktop.tables["plans"]
    plan_row, = plans.get_children()
    assert plans.set(plan_row, "id") == plan["id"]
    detail = desktop.plan_detail.get("1.0", "end-1c")
    assert plan["digest"] in detail
    assert "node.example.test:51820" in detail

    assert workspace_files() == before


def test_load_lab01_workspace_reads_public_observation_and_journal(tmp_path):
    import json
    import sqlite3
    from pvm.desktop_data import load_workspace

    ws = tmp_path / "lab01-ws"
    ws.mkdir()
    (ws / "lab01-spec.json").write_text(json.dumps({
        "instance_id": "12345",
        "endpoint": "198.51.100.10",
        "source_cidr": "203.0.113.5/32",
        "server_address": "10.203.218.1/24",
        "peer_address": "10.203.218.2/32",
        "revision": "lab01-win-tunnel-v2",
    }), encoding="utf-8")
    (ws / "lab01-observation.json").write_text(json.dumps({
        "observed_at": 1795427218,
        "cloud": {"endpoint": "198.51.100.10"},
        "guest": {
            "wg0_exists": True,
            "wg0_listen_port": "51820",
            "ipv4_forwarding": "0",
            "pending": False,
            "units": {"wg-quick@wg0.service": {"ActiveState": "active"}},
            "owner": {"config": {"revision": "lab01-win-tunnel-v2"}},
        },
    }), encoding="utf-8")
    digest = "a" * 64
    (ws / f"lab01-plan-{digest}.json").write_text(json.dumps({
        "digest": digest,
        "action": "install",
        "target": {"name": "vpn-lab-01"},
        "spec": {
            "revision": "lab01-win-tunnel-v2",
            "source_cidr": "203.0.113.5/32",
            "server_address": "10.203.218.1/24",
            "peer_address": "10.203.218.2/32",
        },
        "observation": {"observed_at": 1795427218, "guest": {"wg0_exists": False, "ipv4_forwarding": "0"}},
        "expires_at": 1795428118,
    }), encoding="utf-8")
    with sqlite3.connect(tmp_path / "lab01-attempts.sqlite3") as db:
        db.execute("CREATE TABLE attempts (digest TEXT PRIMARY KEY, target TEXT NOT NULL, status TEXT NOT NULL)")
        db.execute("INSERT INTO attempts VALUES (?, ?, ?)", (digest, "12345", "applied"))

    data = load_workspace(ws, device="win-host")
    assert data["access"] == "eligible"
    assert data["nodes"][0]["resource"] == "vpn-lab-01"
    assert data["nodes"][0]["endpoint"] == "198.51.100.10:51820"
    assert data["nodes"][0]["status"] == "enabled"
    assert data["nodes"][0]["revision"] == "lab01-win-tunnel-v2"
    assert len(data["plans"]) == 1
    assert data["plans"][0]["id"] == "install-aaaaaaaa"
    assert data["plans"][0]["result"]["state"] == "succeeded"


def test_desktop_enables_multi_node_actions_and_exports_clash(desktop_root: tk.Tk, tmp_path: Path, monkeypatch) -> None:
    import json
    from pvm.nodes import import_lab01_workspace

    desktop = Desktop(desktop_root, device="win-host")
    assert str(desktop.export_clash_btn.cget("state")) == "disabled"
    assert str(desktop.add_node_btn.cget("state")) == "disabled"

    lab01_ws = tmp_path / "lab01-src"
    lab01_ws.mkdir(mode=0o700)
    (lab01_ws / "lab01-spec.json").write_text(json.dumps({
        "instance_id": "12345",
        "endpoint": "198.51.100.10",
        "ssh_user": "Admin",
        "host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD",
        "source_cidr": "203.0.113.5/32",
        "server_address": "10.203.218.1/24",
        "peer_address": "10.203.218.2/32",
        "server_public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=",
        "peer_public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI=",
        "ipv4_egress": True,
        "revision": "lab01-win-egress-v1",
        "secret_ref": {
            "logical_key_id": "lab01-server",
            "version": 1,
            "kind": "wireguard-private-key",
            "fingerprint": None,
            "custody": "local",
        },
    }), encoding="utf-8")
    multi_ws = tmp_path / "multi-ws"
    multi_ws.mkdir(mode=0o700)
    import_lab01_workspace(multi_ws, lab01_ws)

    assert desktop.open_workspace(multi_ws) is True
    assert str(desktop.export_clash_btn.cget("state")) == "normal"
    assert str(desktop.add_node_btn.cget("state")) == "normal"

    monkeypatch.setattr("pvm.nodes._resolve_native", lambda _ref: bytes(range(33, 65)))
    exported = desktop.export_clash()
    assert exported.is_file()
    assert "Personal VPN" in exported.read_text(encoding="utf-8")
