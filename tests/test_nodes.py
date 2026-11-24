from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import subprocess
import urllib.error
import urllib.request
from copy import deepcopy
from pathlib import Path

import pytest

from pvm import remote_agent
from pvm.adapters.ssh_runner import NativeSshRunner, SshRunnerError, fetch_host_key, parse_ed25519_host_key
from pvm.desktop_data import load_workspace
from pvm.nodes import (
    ClashSubscriptionServer,
    NodeError,
    NodeJournal,
    allocate_subnet,
    approve_node_plan,
    build_node_plan,
    execute_node_plan,
    import_lab01_workspace,
    onboard_node,
    render_multi_node_clash_profile,
    validate_node_spec,
)


NOW = 1800000100
SYNTHETIC_SERVER_SECRET = bytes(range(1, 33))
SYNTHETIC_CLIENT_SECRET = bytes(range(33, 65))
SYNTHETIC_HOST_KEY = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD"
)
SERVER_PUB = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="
CLIENT_PUB = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI="


@pytest.fixture
def node_spec() -> dict:
    return {
        "node_id": "jp-tokyo-01",
        "provider": "vultr",
        "region": "Tokyo",
        "endpoint": "203.0.113.50",
        "ssh_user": "root",
        "ssh_port": 22,
        "host_key": SYNTHETIC_HOST_KEY,
        "listen_port": 51820,
        "source_cidr": "0.0.0.0/0",
        "server_address": "10.203.219.1/24",
        "peer_address": "10.203.219.2/32",
        "server_public_key": SERVER_PUB,
        "peer_public_key": CLIENT_PUB,
        "ipv4_egress": True,
        "revision": "jp-tokyo-01-v1",
        "secret_ref": {
            "logical_key_id": "jp-tokyo-01-server",
            "version": 1,
            "kind": "wireguard-private-key",
            "fingerprint": None,
            "custody": "local",
        },
        "client_key_ref": {
            "logical_key_id": "lab01-windows-client",
            "version": 1,
            "kind": "wireguard-private-key",
            "fingerprint": None,
            "custody": "local",
        },
    }


@pytest.fixture
def node_observation() -> dict:
    return {
        "observed_at": NOW,
        "guest": {
            "node_id": "jp-tokyo-01",
            "machine_id": "0" * 32,
            "os_id": "ubuntu",
            "os_version": "24.04",
            "egress_interface": "enp1s0",
            "ipv4_forwarding": "0",
            "pending": False,
        },
    }


def test_allocate_subnet_skips_used_ranges() -> None:
    existing = [
        {"server_address": "10.203.218.1/24"},
        {"server_address": "10.203.219.1/24"},
    ]
    assert allocate_subnet([]) == ("10.203.218.1/24", "10.203.218.2/32")
    assert allocate_subnet(existing) == ("10.203.220.1/24", "10.203.220.2/32")


def test_remote_agent_detect_default_interface_respects_metric_and_skips_wg0() -> None:
    for nic in ("ens4", "eth0", "enp1s0"):
        routes = [
            {"dst": "default", "dev": "wg0", "metric": 10},
            {"dst": "default", "dev": nic, "metric": 100},
            {"dst": "default", "dev": "eth1", "metric": 200},
        ]
        assert remote_agent.detect_default_interface(routes) == nic


def test_remote_agent_render_rules_handles_egress_and_source_cidr() -> None:
    cfg_open_egress = remote_agent.desired_config({
        "revision": "v1",
        "listen_port": 51820,
        "server_address": "10.203.219.1/24",
        "peer_address": "10.203.219.2/32",
        "source_cidr": "0.0.0.0/0",
        "server_public_key": SERVER_PUB,
        "peer_public_key": CLIENT_PUB,
        "ipv4_egress": True,
    })
    rules_open = remote_agent.render_rules(cfg_open_egress, "enp1s0").decode("ascii")
    assert "ip saddr !=" not in rules_open
    assert 'oifname "enp1s0" ip saddr 10.203.219.2/32 accept' in rules_open
    assert 'oifname "enp1s0" ip saddr 10.203.219.2/32 masquerade' in rules_open
    assert "169.254.0.0/16" in rules_open
    assert "10.0.0.0/8" in rules_open

    cfg_locked_tunnel = remote_agent.desired_config({
        "revision": "v1",
        "listen_port": 51820,
        "server_address": "10.203.218.1/24",
        "peer_address": "10.203.218.2/32",
        "source_cidr": "198.51.100.7/32",
        "server_public_key": SERVER_PUB,
        "peer_public_key": CLIENT_PUB,
        "ipv4_egress": False,
    })
    rules_locked = remote_agent.render_rules(cfg_locked_tunnel, "ens4").decode("ascii")
    assert "ip saddr != 198.51.100.7/32 udp dport 51820 drop" in rules_locked
    assert "chain postrouting" not in rules_locked
    assert 'iifname "wg0" drop' in rules_locked


def test_remote_agent_observe_tolerates_empty_wireguard_link_objects(monkeypatch, tmp_path: Path) -> None:
    mid = tmp_path / "machine-id"
    mid.write_text("a" * 32 + "\n", encoding="ascii")
    fwd = tmp_path / "ip_forward"
    fwd.write_text("0\n", encoding="ascii")
    monkeypatch.setattr(remote_agent, "MACHINE_ID", mid)
    monkeypatch.setattr(remote_agent, "FORWARDING", fwd)
    monkeypatch.setattr(remote_agent, "ALL_FILES", ())
    monkeypatch.setattr(remote_agent, "PENDING", tmp_path / "pending.json")
    monkeypatch.setattr(remote_agent, "nft_observation", lambda: ("b" * 64, None))
    monkeypatch.setattr(remote_agent, "observed_owner", lambda _: None)
    monkeypatch.setattr(remote_agent, "unit_state", lambda _: {
        "LoadState": "loaded", "ActiveState": "inactive", "UnitFileState": "disabled",
        "FragmentPath": "", "DropInPaths": "",
    })
    monkeypatch.setattr(
        remote_agent,
        "package_version",
        lambda name: "1.0.20210914-1ubuntu4" if name == "wireguard-tools" else "1.0.9",
    )
    monkeypatch.setattr(remote_agent.platform, "freedesktop_os_release", lambda: {"ID": "ubuntu", "VERSION_ID": "24.04"})

    def fake_run(*args, **kwargs):
        if args == (remote_agent.IP, "-j", "-4", "route", "show", "default"):
            return '[{"dst":"default","dev":"enp1s0","metric":100}]'
        if args == (remote_agent.IP, "-j", "-4", "route", "show", "table", "all"):
            return "[]"
        if args in (
            (remote_agent.IP, "-j", "link", "show"),
            (remote_agent.IP, "-j", "link", "show", "type", "wireguard"),
        ):
            return "[{}, {}]"
        if args == (remote_agent.IP, "-j", "-4", "address", "show"):
            return "[]"
        if args[:2] == ("/usr/sbin/modinfo", "-F"):
            return "/lib/modules/wireguard.ko.zst"
        if args[:1] == ("/usr/bin/ss",):
            return ""
        raise AssertionError(f"Unexpected command: {args}")

    monkeypatch.setattr(remote_agent, "run", fake_run)
    obs = remote_agent.observe("jp-tokyo-01")
    assert obs["egress_interface"] == "enp1s0"
    assert obs["wg0_exists"] is False
    assert obs["wg0_public_key"] == ""


def test_node_plan_immutability_drift_and_pending_pause(node_spec: dict, node_observation: dict, tmp_path: Path) -> None:
    impl_digest = "c" * 64
    plan = build_node_plan(node_spec, node_observation, "install", now=NOW, implementation_digest=impl_digest)
    journal = NodeJournal(tmp_path / "nodes-attempts.sqlite3")
    approval = approve_node_plan(plan, plan["digest"], now=NOW)
    journal.record_approval(plan, approval)

    class DriftRunner:
        implementation_digest = impl_digest

        def observe(self, spec):
            drifted = deepcopy(node_observation["guest"])
            drifted["egress_interface"] = "eth9"
            return drifted

        def mutate(self, plan, key):
            raise AssertionError("mutate must not run after drift")

    with pytest.raises(NodeError, match="observation changed"):
        execute_node_plan(plan, approval, DriftRunner(), journal, lambda _: SYNTHETIC_SERVER_SECRET, clock=lambda: NOW + 5)

    class UnknownOutcomeRunner:
        implementation_digest = impl_digest

        def observe(self, spec):
            return deepcopy(node_observation["guest"])

        def mutate(self, plan, key):
            raise RuntimeError("transport lost")

    with pytest.raises(NodeError, match="outcome is unknown"):
        execute_node_plan(
            plan, approval, UnknownOutcomeRunner(), journal, lambda _: SYNTHETIC_SERVER_SECRET, clock=lambda: NOW + 5,
        )
    assert journal.status("jp-tokyo-01") == {plan["digest"]: "pending"}
    with pytest.raises(NodeError, match="manual reconciliation"):
        journal.assert_available(plan, approval)


def test_render_multi_node_clash_profile_and_subscription_server(node_spec: dict) -> None:
    node2 = {
        **node_spec,
        "node_id": "vpn-lab-01",
        "provider": "gcp",
        "region": "us-west1-a",
        "endpoint": "198.51.100.10",
        "server_address": "10.203.218.1/24",
        "peer_address": "10.203.218.2/32",
        "server_public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM=",
        "revision": "lab01-win-egress-v1",
    }
    yaml_text = render_multi_node_clash_profile([
        (node2, SYNTHETIC_CLIENT_SECRET),
        (node_spec, SYNTHETIC_CLIENT_SECRET),
    ])
    assert '  - name: "vpn-lab-01"' in yaml_text
    assert '  - name: "jp-tokyo-01"' in yaml_text
    assert '  - name: "Personal VPN"' in yaml_text
    assert '  - name: "自动测速"' in yaml_text
    assert "type: url-test" in yaml_text
    assert "GEOIP,CN,DIRECT" in yaml_text
    assert "MATCH,Personal VPN" in yaml_text

    server = ClashSubscriptionServer(yaml_text, port=0, max_requests=2).start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        base_url = f"http://127.0.0.1:{server.port}/sub"
        with pytest.raises(urllib.error.HTTPError) as exc_missing:
            opener.open(base_url, timeout=3)
        assert exc_missing.value.code == 403

        with pytest.raises(urllib.error.HTTPError) as exc_bad:
            opener.open(f"{base_url}?token=wrong", timeout=3)
        assert exc_bad.value.code == 403

        with opener.open(server.url, timeout=3) as resp1:
            assert resp1.status == 200
            assert resp1.read().decode("utf-8") == yaml_text
        assert not server.done.is_set()

        with opener.open(server.url, timeout=3) as resp2:
            assert resp2.status == 200
            assert resp2.headers.get("Cache-Control") == "no-store"
        assert server.wait(timeout=2.0)
    finally:
        server.shutdown()


def test_native_ssh_runner_pins_host_key_and_keeps_secret_out_of_argv(node_spec: dict, tmp_path: Path, monkeypatch) -> None:
    id_file = tmp_path / "id_ed25519"
    id_file.write_text("SYNTHETIC_SSH_KEY\n", encoding="ascii")
    runner = NativeSshRunner(str(id_file))

    captured: dict = {}

    def fake_run(cmd, *, input, capture_output, timeout, check):
        captured["cmd"] = cmd
        captured["input"] = input
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps({"status": "observed", "baseline": {"node_id": "jp-tokyo-01"}}).encode("utf-8"),
            stderr=b"",
        )

    monkeypatch.setattr("pvm.adapters.ssh_runner._find_openssh_tool", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr("pvm.adapters.ssh_runner.subprocess.run", fake_run)

    baseline = runner.observe(node_spec)
    assert baseline == {"node_id": "jp-tokyo-01"}
    assert "StrictHostKeyChecking=yes" in captured["cmd"]
    assert "HostKeyAlias=pvm-node-jp-tokyo-01" in captured["cmd"]
    assert "HostKeyAlgorithms=ssh-ed25519" in captured["cmd"]
    payload = json.loads(captured["input"].decode("utf-8"))
    assert payload["request"]["action"] == "observe"
    assert base64.b64decode(payload["agent"]) == Path(remote_agent.__file__).read_bytes()

    plan = build_node_plan(
        node_spec,
        {"observed_at": NOW, "guest": {"node_id": "jp-tokyo-01", "pending": False}},
        "install",
        now=NOW,
        implementation_digest=runner.implementation_digest,
    )
    secret_b64 = base64.b64encode(SYNTHETIC_SERVER_SECRET).decode("ascii")
    captured.clear()

    def fake_mutate(cmd, *, input, capture_output, timeout, check):
        captured["cmd"] = cmd
        captured["input"] = input
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps({"status": "applied", "baseline": {"node_id": "jp-tokyo-01"}}).encode("utf-8"),
            stderr=b"",
        )

    monkeypatch.setattr("pvm.adapters.ssh_runner.subprocess.run", fake_mutate)
    outcome = runner.mutate(plan, SYNTHETIC_SERVER_SECRET)
    assert outcome["status"] == "applied"
    assert all(secret_b64 not in arg for arg in captured["cmd"])
    mutate_payload = json.loads(captured["input"].decode("utf-8"))
    assert mutate_payload["request"]["private_key"] == secret_b64

    # Verify fetch_host_key parses ssh-keyscan output and validates Ed25519 wire format
    monkeypatch.setattr(
        "pvm.adapters.ssh_runner.subprocess.run",
        lambda *a, **kw: subprocess.CompletedProcess(
            a[0], 0, stdout=f"203.0.113.50 {SYNTHETIC_HOST_KEY}\n", stderr="",
        ),
    )
    scanned = fetch_host_key("203.0.113.50", ssh_port=22)
    assert scanned["host_key"] == SYNTHETIC_HOST_KEY
    assert scanned["fingerprint"].startswith("SHA256:")


def test_load_multi_node_workspace_and_onboarding_and_lab01_import(tmp_path: Path) -> None:
    lab01_ws = tmp_path / "lab01-src"
    lab01_ws.mkdir(mode=0o700)
    (lab01_ws / "lab01-spec.json").write_text(json.dumps({
        "instance_id": "12345",
        "endpoint": "198.51.100.10",
        "ssh_user": "Admin",
        "host_key": SYNTHETIC_HOST_KEY,
        "source_cidr": "203.0.113.5/32",
        "server_address": "10.203.218.1/24",
        "peer_address": "10.203.218.2/32",
        "server_public_key": SERVER_PUB,
        "peer_public_key": CLIENT_PUB,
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
    (lab01_ws / "lab01-observation.json").write_text(json.dumps({
        "observed_at": NOW,
        "cloud": {"endpoint": "198.51.100.10"},
        "guest": {
            "wg0_exists": True,
            "wg0_listen_port": "51820",
            "ipv4_forwarding": "1",
            "pending": False,
            "units": {"wg-quick@wg0.service": {"ActiveState": "active"}},
            "owner": {"config": {"revision": "lab01-win-egress-v1"}},
        },
    }), encoding="utf-8")

    multi_ws = tmp_path / "multi-ws"
    multi_ws.mkdir(mode=0o700)
    import_lab01_workspace(multi_ws, lab01_ws)

    stored_secrets: dict[str, bytes] = {"lab01-windows-client": SYNTHETIC_CLIENT_SECRET}
    gen_counter = 0

    def fake_gen():
        nonlocal gen_counter
        gen_counter += 1
        return bytes(range(10, 42)), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ="

    new_spec = onboard_node(
        multi_ws,
        node_id="sg-node-01",
        endpoint="198.51.100.88",
        provider="hetzner",
        region="Singapore",
        host_key=SYNTHETIC_HOST_KEY,
        generate_keypair=fake_gen,
        store_secret=lambda ref, val: stored_secrets.__setitem__(ref["logical_key_id"], val),
        resolve_secret=lambda ref: stored_secrets[ref["logical_key_id"]],
        derive_pubkey=lambda _: CLIENT_PUB,
    )
    assert new_spec["server_address"] == "10.203.219.1/24"
    assert new_spec["peer_address"] == "10.203.219.2/32"
    assert gen_counter == 1
    assert "sg-node-01-server" in stored_secrets

    # Create a plan + applied attempt record for sg-node-01
    obs = {
        "observed_at": NOW,
        "guest": {"node_id": "sg-node-01", "wg0_exists": False, "ipv4_forwarding": "0", "pending": False},
    }
    plan = build_node_plan(new_spec, obs, "install", now=NOW, implementation_digest="d" * 64)
    (multi_ws / "nodes" / "sg-node-01" / f"plan-{plan['digest']}.json").write_text(json.dumps(plan), encoding="utf-8")
    journal = NodeJournal(multi_ws / "nodes-attempts.sqlite3")
    approval = approve_node_plan(plan, plan["digest"], now=NOW)
    journal.record_approval(plan, approval)
    journal.begin(plan, approval)
    journal.finish(plan, "applied")

    desktop_snap = load_workspace(multi_ws, device="win-host")
    assert desktop_snap["workspace_kind"] == "multi-node"
    assert desktop_snap["access"] == "eligible"
    assert [n["resource"] for n in desktop_snap["nodes"]] == ["sg-node-01", "vpn-lab-01"]
    assert desktop_snap["nodes"][1]["status"] == "enabled"
    assert len(desktop_snap["plans"]) == 1
    assert desktop_snap["plans"][0]["id"] == f"install-{plan['digest'][:8]}"
    assert desktop_snap["plans"][0]["result"]["state"] == "succeeded"
