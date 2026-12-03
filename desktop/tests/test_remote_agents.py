"""Offline contract tests for embedded sing-box and WireGuard remote Python agents."""

from __future__ import annotations

import base64
import json
import re
import types
from pathlib import Path

REMOTE_SCRIPTS_RS = Path(__file__).resolve().parent.parent / "src-tauri" / "src" / "remote_scripts.rs"


def load_embedded_agents():
    raw = REMOTE_SCRIPTS_RS.read_text(encoding="utf-8")
    blocks = re.findall(r'br#####"(.*?)"#####;', raw, re.S)
    assert len(blocks) == 2, f"Expected 2 embedded agents, found {len(blocks)}"
    sb_mod = types.ModuleType("singbox_agent")
    wg_mod = types.ModuleType("wireguard_agent")
    exec(compile(blocks[0], "singbox_agent.py", "exec"), sb_mod.__dict__)
    exec(compile(blocks[1], "wireguard_agent.py", "exec"), wg_mod.__dict__)
    return sb_mod, wg_mod


def test_singbox_multi_user_vless_and_hy2():
    sb_mod, _ = load_embedded_agents()
    pub_b64u = base64.urlsafe_b64encode(b"\x11" * 32).decode("ascii").rstrip("=")
    priv_b64u = base64.urlsafe_b64encode(b"\x22" * 32).decode("ascii").rstrip("=")

    desired_vless = sb_mod.desired_config(
        {
            "protocol": "vless-reality",
            "revision": "us-01-v2",
            "listen_port": 443,
            "sni": "www.apple.com",
            "source_cidr": "0.0.0.0/0",
            "reality_public_key": pub_b64u,
            "reality_short_id": "a1b2c3d4",
            "flow": "xtls-rprx-vision",
            "users_hash": "a" * 64,
        }
    )
    assert desired_vless["users_hash"] == "a" * 64
    cfg = json.loads(
        sb_mod.render_singbox_config(
            desired_vless,
            reality_private_key=priv_b64u,
            client_users=[
                {"name": "dev-iphone", "uuid": "11111111-1111-4111-8111-111111111111"},
                {"name": "dev-mac", "uuid": "22222222-2222-4222-8222-222222222222"},
            ],
        )
    )
    users = cfg["inbounds"][0]["users"]
    assert len(users) == 2
    assert users[0]["name"] == "dev-iphone"
    assert users[0]["flow"] == "xtls-rprx-vision"
    assert users[1]["uuid"] == "22222222-2222-4222-8222-222222222222"

    # Backward-compatible single-user fallback when client_users is omitted
    desired_hy2 = sb_mod.desired_config(
        {
            "protocol": "hysteria2",
            "revision": "jp-01-v1",
            "listen_port": 8443,
            "sni": "bing.com",
            "source_cidr": "0.0.0.0/0",
        }
    )
    cfg_single = json.loads(sb_mod.render_singbox_config(desired_hy2, password="fallback-password"))
    assert cfg_single["inbounds"][0]["users"] == [{"name": "pvm-default", "password": "fallback-password"}]

    # Multi-user Hysteria2
    cfg_multi_hy2 = json.loads(
        sb_mod.render_singbox_config(
            desired_hy2,
            client_users=[
                {"name": "dev-a", "password": "pw-a"},
                {"name": "dev-b", "password": "pw-b"},
            ],
        )
    )
    assert len(cfg_multi_hy2["inbounds"][0]["users"]) == 2
    assert cfg_multi_hy2["inbounds"][0]["users"][1]["password"] == "pw-b"


def test_wireguard_multi_peer_and_nftables():
    _, wg_mod = load_embedded_agents()
    k_srv = base64.b64encode(b"\x01" * 32).decode("ascii")
    k_p1 = base64.b64encode(b"\x02" * 32).decode("ascii")
    k_p2 = base64.b64encode(b"\x03" * 32).decode("ascii")

    desired = wg_mod.desired_config(
        {
            "revision": "sg-wg-v2",
            "listen_port": 51820,
            "server_address": "10.203.10.1/24",
            "peer_address": "10.203.10.2/32",
            "source_cidr": "0.0.0.0/0",
            "server_public_key": k_srv,
            "peer_public_key": k_p1,
            "ipv4_egress": True,
            "peers": [
                {"public_key": k_p1, "allowed_ips": "10.203.10.10/32"},
                {"public_key": k_p2, "allowed_ips": "10.203.10.11/32"},
            ],
            "peers_hash": "b" * 64,
        }
    )
    rendered_conf = wg_mod.render_config(desired, k_srv).decode("ascii")
    assert rendered_conf.count("[Peer]") == 2
    assert "10.203.10.10/32" in rendered_conf
    assert "10.203.10.11/32" in rendered_conf

    rules = wg_mod.render_rules(desired, "eth0").decode("ascii")
    assert "{ 10.203.10.10/32, 10.203.10.11/32 }" in rules


def test_singbox_validate_owned_files_multi_user_and_pending_reconcile():
    sb_mod, _ = load_embedded_agents()
    pub_b64u = base64.urlsafe_b64encode(b"\x11" * 32).decode("ascii").rstrip("=")
    priv_b64u = base64.urlsafe_b64encode(b"\x22" * 32).decode("ascii").rstrip("=")

    desired = sb_mod.desired_config(
        {
            "protocol": "vless-reality",
            "revision": "us-01-v3",
            "listen_port": 443,
            "sni": "www.apple.com",
            "source_cidr": "0.0.0.0/0",
            "reality_public_key": pub_b64u,
            "reality_short_id": "a1b2c3d4",
            "flow": "xtls-rprx-vision",
            "users_hash": "c" * 64,
        }
    )
    users = [
        {"name": "dev-a", "uuid": "11111111-1111-4111-8111-111111111111"},
        {"name": "dev-b", "uuid": "22222222-2222-4222-8222-222222222222"},
    ]
    singbox_bin = "/usr/local/bin/sing-box"
    files = {
        sb_mod.CONFIG_PATH: sb_mod.render_singbox_config(desired, reality_private_key=priv_b64u, client_users=users),
        sb_mod.RULESET_PATH: sb_mod.render_rules(desired),
        sb_mod.FIREWALL_UNIT: sb_mod.render_firewall_unit(),
        sb_mod.SERVICE_UNIT: sb_mod.render_service_unit(singbox_bin),
    }

    sb_mod.read_owned = lambda path, mode: files[path]
    sb_mod.verify_reality_keypair = lambda priv, pub: None
    orig_lexists = sb_mod.os.path.lexists
    sb_mod.os.path.lexists = lambda path: path in files
    try:
        owner = {"node_id": "us-01", "config": desired, "singbox_bin": singbox_bin}
        assert sb_mod.validate_owned_files(owner) is True
    finally:
        sb_mod.os.path.lexists = orig_lexists

    # ensure_environment rejects pending by default, allows when explicitly reconciling approved pending baseline
    obs = {
        "os_id": "debian",
        "os_version": "12",
        "architecture": "x86_64",
        "nftables": "1.0.6",
        "pending": True,
    }
    try:
        sb_mod.ensure_environment(obs)
        raise AssertionError("Expected Blocked when pending=True and allow_reconcile_pending=False")
    except sb_mod.Blocked:
        pass
    sb_mod.ensure_environment(obs, allow_reconcile_pending=True)


def _setup_singbox_sandbox(sb_mod, root: Path):
    etc_dir = root / "etc_pvm_singbox"
    data_dir = root / "var_pvm_singbox"
    sys_dir = root / "systemd"
    etc_dir.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    sys_dir.mkdir(parents=True, exist_ok=True)

    sb_mod.ETC_DIR = etc_dir
    sb_mod.CONFIG_PATH = etc_dir / "config.json"
    sb_mod.HY2_CERT_PATH = etc_dir / "hy2-cert.pem"
    sb_mod.HY2_KEY_PATH = etc_dir / "hy2-key.pem"
    sb_mod.RULESET_PATH = etc_dir / "pvm-singbox.nft"
    sb_mod.SERVICE_UNIT = sys_dir / sb_mod.SERVICE_NAME
    sb_mod.FIREWALL_UNIT = sys_dir / sb_mod.FIREWALL_SERVICE
    sb_mod.CORE_FILES = (sb_mod.RULESET_PATH, sb_mod.FIREWALL_UNIT, sb_mod.SERVICE_UNIT, sb_mod.CONFIG_PATH)
    sb_mod.HY2_TLS_FILES = (sb_mod.HY2_KEY_PATH, sb_mod.HY2_CERT_PATH)
    sb_mod.ALL_FILES = (*sb_mod.CORE_FILES, *sb_mod.HY2_TLS_FILES)
    sb_mod.DATA_DIR = data_dir
    sb_mod.OWNER_PATH = data_dir / "owned.json"
    sb_mod.PENDING_PATH = data_dir / "pending.json"

    state = {"active": False, "hy2_gen_calls": 0}

    def fake_read_owned(path: Path, mode: int) -> bytes:
        return Path(path).read_bytes()

    def fake_req_dir(path: Path, mode: int) -> None:
        Path(path).mkdir(parents=True, exist_ok=True)

    def fake_save(path: Path, data: bytes, mode: int, *, overwrite: bool = False) -> None:
        if not overwrite and Path(path).exists():
            raise sb_mod.Blocked(f"Refusing to overwrite unexpected path {path}.")
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_bytes(data)

    def fake_run(*args, stdin=None, timeout=20, codes=(0,)):
        cmd = str(args[0])
        if cmd == sb_mod.SYSTEMCTL:
            if len(args) >= 2 and args[1] == "enable":
                state["active"] = True
            elif len(args) >= 2 and args[1] == "disable":
                state["active"] = False
            return ""
        if cmd == sb_mod.OPENSSL:
            state["hy2_gen_calls"] += 1
            sb_mod.HY2_KEY_PATH.write_bytes(f"HY2-KEY-{state['hy2_gen_calls']}".encode("ascii"))
            sb_mod.HY2_CERT_PATH.write_bytes(f"HY2-CERT-{state['hy2_gen_calls']}".encode("ascii"))
            return ""
        return ""

    sb_mod.read_owned = fake_read_owned
    sb_mod.require_directory = fake_req_dir
    sb_mod.save = fake_save
    sb_mod.run = fake_run
    sb_mod.machine_id = lambda: "0123456789abcdef0123456789abcdef"
    sb_mod.platform.freedesktop_os_release = lambda: {"ID": "ubuntu", "VERSION_ID": "24.04"}
    sb_mod.package_version = lambda name: "1.0.9"
    sb_mod.find_singbox_binary = lambda: "/usr/local/bin/sing-box"
    sb_mod.singbox_version = lambda path: "1.14.5"
    sb_mod.ensure_singbox_installed = lambda obs, *, need_openssl: "/usr/local/bin/sing-box"
    sb_mod.nft_observation = lambda: ("nft-all", "nft-dedicated" if state["active"] else None)
    sb_mod.unit_state = lambda name: {
        "LoadState": "loaded" if state["active"] else "not-found",
        "ActiveState": "active" if state["active"] else "inactive",
        "UnitFileState": "enabled" if state["active"] else "disabled",
        "FragmentPath": "",
        "DropInPaths": "",
    }
    orig_observe = sb_mod.observe

    def fake_observe(node_id: str, listen_port: int = 443, protocol: str = "vless-reality") -> dict:
        orig_run = sb_mod.run

        def observe_run(*args, **kwargs):
            if str(args[0]) == sb_mod.SS:
                return "LISTEN 0 4096 *:443 *:*" if state["active"] else ""
            return orig_run(*args, **kwargs)

        sb_mod.run = observe_run
        try:
            return orig_observe(node_id, listen_port=listen_port, protocol=protocol)
        finally:
            sb_mod.run = orig_run

    sb_mod.observe = fake_observe
    return state


def test_singbox_schema2_server_keygen_partition_merge_and_r3():
    import tempfile

    sb_mod, _ = load_embedded_agents()
    with tempfile.TemporaryDirectory() as tmp:
        _setup_singbox_sandbox(sb_mod, Path(tmp))

        # 1. PC-A fresh deploy: server generates Reality keypair & short_id, private_key omitted from request
        obs0 = sb_mod.observe("node-a", 443, "vless-reality")
        uuid_a = "11111111-1111-4111-8111-111111111111"
        uuid_phone = "22222222-2222-4222-8222-222222222222"
        req_a = {
            "action": "install",
            "node_id": "node-a",
            "plan_digest": "a" * 64,
            "controller_id": "pc-a",
            "controller_label": "Desktop-A",
            "controller_users": [
                {"id": "ctrl-pc-a", "name": "Desktop-A (local)", "kind": "controller", "uuid": uuid_a},
                {"id": "dev-iphone", "name": "iPhone", "kind": "device", "uuid": uuid_phone},
            ],
            "config": {
                "protocol": "vless-reality",
                "revision": "node-a-v1",
                "listen_port": 443,
                "sni": "www.apple.com",
                "source_cidr": "0.0.0.0/0",
                "reality_public_key": "",
                "reality_short_id": "",
                "flow": "xtls-rprx-vision",
            },
        }
        assert sb_mod.apply_install(req_a, obs0) == "applied"
        obs1 = sb_mod.observe("node-a", 443, "vless-reality")
        assert obs1["managed_files_valid"] is True
        owner1 = obs1["owner"]
        assert owner1["schema"] == 2
        srv_pub1 = owner1["config"]["reality_public_key"]
        srv_sid1 = owner1["config"]["reality_short_id"]
        assert len(srv_pub1) == 43
        assert len(srv_sid1) == 8
        # Private key must NEVER appear in owned.json or observe output
        owned_raw = sb_mod.OWNER_PATH.read_text(encoding="ascii")
        cfg_json = json.loads(sb_mod.CONFIG_PATH.read_text(encoding="utf-8"))
        srv_priv1 = cfg_json["inbounds"][0]["tls"]["reality"]["private_key"]
        assert srv_priv1 not in owned_raw
        assert uuid_a not in owned_raw

        # 2. PC-B joins same VPS (using different local node_id) -> preserves server key & PC-A partition
        obs_b0 = sb_mod.observe("node-b", 443, "vless-reality")
        uuid_b = "33333333-3333-4333-8333-333333333333"
        req_b = {
            "action": "install",
            "node_id": "node-b",
            "plan_digest": "b" * 64,
            "controller_id": "pc-b",
            "controller_label": "Laptop-B",
            "controller_users": [
                {"id": "ctrl-pc-b", "name": "Laptop-B (local)", "kind": "controller", "uuid": uuid_b},
            ],
            "config": {
                "protocol": "vless-reality",
                "revision": "node-b-v1",
                "listen_port": 443,
                "sni": "www.apple.com",
                "source_cidr": "0.0.0.0/0",
                "reality_public_key": srv_pub1,
                "reality_short_id": srv_sid1,
                "flow": "xtls-rprx-vision",
            },
        }
        assert sb_mod.apply_install(req_b, obs_b0) == "applied"
        cfg_after_b = json.loads(sb_mod.CONFIG_PATH.read_text(encoding="utf-8"))
        assert cfg_after_b["inbounds"][0]["tls"]["reality"]["private_key"] == srv_priv1
        user_uuids = {u["name"]: u["uuid"] for u in cfg_after_b["inbounds"][0]["users"]}
        assert user_uuids == {"ctrl-pc-a": uuid_a, "dev-iphone": uuid_phone, "ctrl-pc-b": uuid_b}

        # 3. PC-B updates shared port & SNI -> still preserves PC-A credentials and Reality key
        obs_b1 = sb_mod.observe("node-b", 443, "vless-reality")
        req_b_port = json.loads(json.dumps(req_b))
        req_b_port["config"]["listen_port"] = 8443
        req_b_port["config"]["sni"] = "www.microsoft.com"
        assert sb_mod.apply_install(req_b_port, obs_b1) == "applied"
        obs_b2 = sb_mod.observe("node-b", 8443, "vless-reality")
        assert obs_b2["owner"]["config"]["listen_port"] == 8443
        assert obs_b2["owner"]["config"]["reality_public_key"] == srv_pub1
        assert set(obs_b2["owner"]["controllers"].keys()) == {"pc-a", "pc-b"}

        # 4. Destructive ops without confirm_r3 MUST raise Blocked when other controller exists
        req_rot_no_r3 = json.loads(json.dumps(req_b_port))
        req_rot_no_r3["rotate_server_key"] = True
        try:
            sb_mod.apply_install(req_rot_no_r3, obs_b2)
            raise AssertionError("Expected Blocked on rotate_server_key without confirm_r3")
        except sb_mod.Blocked:
            pass

        req_revoke_no_r3 = json.loads(json.dumps(req_b_port))
        req_revoke_no_r3["revoke_controllers"] = ["pc-a"]
        try:
            sb_mod.apply_install(req_revoke_no_r3, obs_b2)
            raise AssertionError("Expected Blocked on revoke_controllers without confirm_r3")
        except sb_mod.Blocked:
            pass

        try:
            sb_mod.apply_uninstall({"action": "uninstall", "node_id": "node-b", "plan_digest": "u" * 64, "controller_id": "pc-b"}, obs_b2)
            raise AssertionError("Expected Blocked on uninstall without confirm_r3")
        except sb_mod.Blocked:
            pass

        # 5. With confirm_r3=True, rotate_server_key generates new Reality keypair while keeping users
        req_rot_ok = dict(req_rot_no_r3, confirm_r3=True)
        assert sb_mod.apply_install(req_rot_ok, obs_b2) == "applied"
        obs_b3 = sb_mod.observe("node-b", 8443, "vless-reality")
        assert obs_b3["owner"]["config"]["reality_public_key"] != srv_pub1
        assert set(obs_b3["owner"]["controllers"].keys()) == {"pc-a", "pc-b"}

        # 6. With confirm_r3=True, revoke_controllers=["pc-a"] removes pc-a and keeps pc-b
        req_rev_ok = json.loads(json.dumps(req_revoke_no_r3))
        req_rev_ok["confirm_r3"] = True
        req_rev_ok["config"]["reality_public_key"] = obs_b3["owner"]["config"]["reality_public_key"]
        req_rev_ok["config"]["reality_short_id"] = obs_b3["owner"]["config"]["reality_short_id"]
        assert sb_mod.apply_install(req_rev_ok, obs_b3) == "applied"
        obs_b4 = sb_mod.observe("node-b", 8443, "vless-reality")
        assert set(obs_b4["owner"]["controllers"].keys()) == {"pc-b"}


def test_singbox_schema1_to_schema2_upgrade_and_hy2_cert_preserve():
    import tempfile

    sb_mod, _ = load_embedded_agents()
    with tempfile.TemporaryDirectory() as tmp:
        state = _setup_singbox_sandbox(sb_mod, Path(tmp))
        # Seed legacy schema 1 deployment
        priv_b64u, pub_b64u = sb_mod.generate_reality_private_key()
        legacy_desired = sb_mod.desired_config(
            {
                "protocol": "vless-reality",
                "revision": "legacy-v1",
                "listen_port": 443,
                "sni": "www.apple.com",
                "source_cidr": "0.0.0.0/0",
                "reality_public_key": pub_b64u,
                "reality_short_id": "aabbccdd",
                "flow": "xtls-rprx-vision",
            }
        )
        legacy_users = [
            {"name": "pvm-default", "uuid": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
            {"name": "dev-old", "uuid": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"},
        ]
        sb_mod.CONFIG_PATH.write_bytes(
            sb_mod.render_singbox_config(legacy_desired, reality_private_key=priv_b64u, client_users=legacy_users)
        )
        sb_mod.RULESET_PATH.write_bytes(sb_mod.render_rules(legacy_desired))
        sb_mod.FIREWALL_UNIT.write_bytes(sb_mod.render_firewall_unit())
        sb_mod.SERVICE_UNIT.write_bytes(sb_mod.render_service_unit("/usr/local/bin/sing-box"))
        sb_mod.OWNER_PATH.write_bytes(
            sb_mod.text_json(
                {
                    "schema": 1,
                    "node_id": "legacy-v1",
                    "singbox_bin": "/usr/local/bin/sing-box",
                    "config": legacy_desired,
                    "plan_digest": "0" * 64,
                    "table": "nft-dedicated",
                }
            )
        )
        state["active"] = True

        obs0 = sb_mod.observe("legacy-v1", 443, "vless-reality")
        assert obs0["owner"]["schema"] == 1
        assert obs0["managed_files_valid"] is True

        # PC-A claims dev-old & adds ctrl-pc-a; pvm-default stays preserved in legacy partition
        req_upgrade = {
            "action": "install",
            "node_id": "legacy-v1",
            "plan_digest": "1" * 64,
            "controller_id": "pc-a",
            "controller_label": "Desktop-A",
            "controller_users": [
                {"id": "ctrl-pc-a", "name": "Desktop-A", "kind": "controller", "uuid": "cccccccc-cccc-4ccc-8ccc-cccccccccccc"},
                {"id": "dev-old", "name": "Old Phone", "kind": "device", "uuid": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"},
            ],
            "config": legacy_desired,
        }
        assert sb_mod.apply_install(req_upgrade, obs0) == "applied"
        obs1 = sb_mod.observe("legacy-v1", 443, "vless-reality")
        assert obs1["owner"]["schema"] == 2
        cfg_up = json.loads(sb_mod.CONFIG_PATH.read_text(encoding="utf-8"))
        assert cfg_up["inbounds"][0]["tls"]["reality"]["private_key"] == priv_b64u
        names_up = {u["name"] for u in cfg_up["inbounds"][0]["users"]}
        assert names_up == {"pvm-default", "ctrl-pc-a", "dev-old"}

    # Hysteria2 cert preservation test (use fresh module load to avoid double-wrapping fake_observe)
    sb_mod2, _ = load_embedded_agents()
    with tempfile.TemporaryDirectory() as tmp2:
        state2 = _setup_singbox_sandbox(sb_mod2, Path(tmp2))
        obs_h0 = sb_mod2.observe("hy2-node", 8443, "hysteria2")
        req_h1 = {
            "action": "install",
            "node_id": "hy2-node",
            "plan_digest": "2" * 64,
            "controller_id": "pc-a",
            "controller_label": "Desktop-A",
            "controller_users": [
                {"id": "ctrl-pc-a", "name": "Desktop-A", "kind": "controller", "password": "pw-a"},
            ],
            "config": {
                "protocol": "hysteria2",
                "revision": "hy2-v1",
                "listen_port": 8443,
                "sni": "bing.com",
                "source_cidr": "0.0.0.0/0",
                "skip_cert_verify": True,
            },
        }
        assert sb_mod2.apply_install(req_h1, obs_h0) == "applied"
        assert state2["hy2_gen_calls"] == 1
        cert_before = sb_mod2.HY2_CERT_PATH.read_bytes()

        obs_h1 = sb_mod2.observe("hy2-node", 8443, "hysteria2")
        req_h2 = dict(req_h1, controller_id="pc-b", controller_label="Laptop-B", controller_users=[
            {"id": "ctrl-pc-b", "name": "Laptop-B", "kind": "controller", "password": "pw-b"},
        ])
        assert sb_mod2.apply_install(req_h2, obs_h1) == "applied"
        # Cert MUST NOT be regenerated when PC-B joins with same SNI!
        assert state2["hy2_gen_calls"] == 1
        assert sb_mod2.HY2_CERT_PATH.read_bytes() == cert_before


def test_wireguard_schema2_server_keygen_partition_merge_and_r3():
    import tempfile

    _, wg_mod = load_embedded_agents()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        wg_dir = root / "etc_wg"
        data_dir = root / "var_wg"
        sys_dir = root / "systemd"
        wg_dir.mkdir(parents=True, exist_ok=True)
        data_dir.mkdir(parents=True, exist_ok=True)
        (sys_dir / f"{wg_mod.WG_SERVICE}.d").mkdir(parents=True, exist_ok=True)

        wg_mod.WIREGUARD = wg_dir / "wg0.conf"
        wg_mod.RULESET = wg_dir / "pvm-node.nft"
        wg_mod.FIREWALL_UNIT = sys_dir / wg_mod.FIREWALL_SERVICE
        wg_mod.WG_DROP_IN = sys_dir / f"{wg_mod.WG_SERVICE}.d/20-pvm-node.conf"
        wg_mod.SYSCTL_CONF = root / "99-pvm-node.conf"
        wg_mod.FILES = (wg_mod.RULESET, wg_mod.FIREWALL_UNIT, wg_mod.WG_DROP_IN, wg_mod.WIREGUARD)
        wg_mod.ALL_FILES = (*wg_mod.FILES, wg_mod.SYSCTL_CONF)
        wg_mod.DATA = data_dir
        wg_mod.OWNER = data_dir / "owned.json"
        wg_mod.PENDING = data_dir / "pending.json"
        fwd_file = root / "ip_forward"
        fwd_file.write_text("0", encoding="ascii")
        wg_mod.FORWARDING = fwd_file

        k_srv1_priv = base64.b64encode(b"\x10" * 32).decode("ascii")
        k_srv1_pub = base64.b64encode(b"\x11" * 32).decode("ascii")
        k_srv2_priv = base64.b64encode(b"\x20" * 32).decode("ascii")
        k_srv2_pub = base64.b64encode(b"\x21" * 32).decode("ascii")
        k_pc_a = base64.b64encode(b"\x31" * 32).decode("ascii")
        k_phone = base64.b64encode(b"\x32" * 32).decode("ascii")
        k_pc_b = base64.b64encode(b"\x33" * 32).decode("ascii")

        state = {"active": False, "genkey_count": 0}

        def fake_save(path: Path, data: bytes, mode: int):
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_bytes(data)

        def fake_run(*args, stdin=None, timeout=20, codes=(0,)):
            cmd = str(args[0])
            if cmd == wg_mod.WG:
                if args[1] == "genkey":
                    state["genkey_count"] += 1
                    return (k_srv1_priv if state["genkey_count"] == 1 else k_srv2_priv) + "\n"
                if args[1] == "pubkey":
                    s = (stdin or "").strip()
                    return (k_srv1_pub if s == k_srv1_priv else k_srv2_pub) + "\n"
                if args[1] == "show":
                    if args[3] == "public-key":
                        priv, _ = wg_mod._parse_existing_wg_conf(wg_mod.WIREGUARD.read_bytes())
                        return (k_srv1_pub if priv == k_srv1_priv else k_srv2_pub) + "\n"
                    if args[3] == "allowed-ips":
                        _, peers = wg_mod._parse_existing_wg_conf(wg_mod.WIREGUARD.read_bytes())
                        return "\n".join(f"{p['public_key']}\t{p['allowed_ips']}" for p in peers)
                    if args[3] == "listen-port":
                        return "51820\n"
            elif cmd == wg_mod.IP:
                if "route" in args:
                    return json.dumps([{"dst": "default", "dev": "eth0", "metric": 100}])
                if "link" in args:
                    return json.dumps([{"ifname": "wg0"}]) if state["active"] else "[]"
                if "address" in args:
                    return json.dumps([{"ifname": "wg0", "addr_info": [{"local": "10.203.10.1", "prefixlen": 24}]}]) if state["active"] else "[]"
            elif cmd == wg_mod.SYSCTL:
                if "net.ipv4.ip_forward=1" in args:
                    fwd_file.write_text("1", encoding="ascii")
                elif "net.ipv4.ip_forward=0" in args:
                    fwd_file.write_text("0", encoding="ascii")
            elif cmd == wg_mod.SYSTEMCTL:
                if len(args) >= 2 and args[1] == "enable":
                    state["active"] = True
                elif len(args) >= 2 and args[1] == "disable":
                    state["active"] = False
            elif cmd == "/usr/bin/ss":
                return "UNCONN 0 0 *:51820 *:*" if state["active"] else ""
            elif cmd == "/usr/sbin/modinfo":
                return "/lib/modules/wireguard.ko\n"
            return ""

        wg_mod.read_owned = lambda path, mode: Path(path).read_bytes()
        wg_mod.require_directory = lambda path, mode: Path(path).mkdir(parents=True, exist_ok=True)
        wg_mod.save = fake_save
        wg_mod.run = fake_run
        wg_mod.machine_id = lambda: "0123456789abcdef0123456789abcdef"
        wg_mod.platform.freedesktop_os_release = lambda: {"ID": "debian", "VERSION_ID": "12"}
        wg_mod.package_version = lambda name: "1.0.0"
        wg_mod.nft_observation = lambda: ("nft-all", "nft-wg" if state["active"] else None)
        wg_mod.unit_state = lambda name: {
            "LoadState": "loaded" if state["active"] else "not-found",
            "ActiveState": "active" if state["active"] else "inactive",
            "UnitFileState": "enabled" if state["active"] else "disabled",
            "FragmentPath": "",
            "DropInPaths": "",
        }

        obs0 = wg_mod.observe("wg-a", 51820)
        req_a = {
            "action": "install",
            "node_id": "wg-a",
            "plan_digest": "a" * 64,
            "controller_id": "pc-a",
            "controller_label": "Desktop-A",
            "controller_peers": [
                {"id": "ctrl-pc-a", "name": "Desktop-A", "kind": "controller", "public_key": k_pc_a, "allowed_ips": "10.203.10.2/32"},
                {"id": "dev-phone", "name": "Phone", "kind": "device", "public_key": k_phone, "allowed_ips": "10.203.10.10/32"},
            ],
            "config": {
                "revision": "wg-a-v1",
                "listen_port": 51820,
                "server_address": "10.203.10.1/24",
                "peer_address": "10.203.10.2/32",
                "source_cidr": "0.0.0.0/0",
                "server_public_key": "",
                "peer_public_key": k_pc_a,
                "ipv4_egress": True,
            },
        }
        assert wg_mod.apply_install(req_a, obs0) == "applied"
        obs1 = wg_mod.observe("wg-a", 51820)
        assert obs1["managed_files_valid"] is True
        assert obs1["owner"]["schema"] == 2
        assert obs1["owner"]["config"]["server_public_key"] == k_srv1_pub
        assert k_srv1_priv not in wg_mod.OWNER.read_text(encoding="ascii")

        # PC-B joins with non-colliding IP -> preserves server key + PC-A peers
        req_b = {
            "action": "install",
            "node_id": "wg-b",
            "plan_digest": "b" * 64,
            "controller_id": "pc-b",
            "controller_label": "Laptop-B",
            "controller_peers": [
                {"id": "ctrl-pc-b", "name": "Laptop-B", "kind": "controller", "public_key": k_pc_b, "allowed_ips": "10.203.10.20/32"},
            ],
            "config": {
                "revision": "wg-b-v1",
                "listen_port": 51820,
                "server_address": "10.203.10.1/24",
                "peer_address": "10.203.10.20/32",
                "source_cidr": "0.0.0.0/0",
                "server_public_key": k_srv1_pub,
                "peer_public_key": k_pc_b,
                "ipv4_egress": True,
            },
        }
        assert wg_mod.apply_install(req_b, obs1) == "applied"
        obs2 = wg_mod.observe("wg-b", 51820)
        assert obs2["managed_files_valid"] is True
        assert len(obs2["owner"]["config"]["peers"]) == 3
        rules_text = wg_mod.RULESET.read_text(encoding="ascii")
        assert "10.203.10.2/32" in rules_text and "10.203.10.10/32" in rules_text and "10.203.10.20/32" in rules_text

        # Colliding IP MUST raise Blocked
        req_conflict = json.loads(json.dumps(req_b))
        req_conflict["controller_id"] = "pc-c"
        req_conflict["controller_peers"][0]["public_key"] = base64.b64encode(b"\x34" * 32).decode("ascii")
        req_conflict["controller_peers"][0]["allowed_ips"] = "10.203.10.2/32"
        try:
            wg_mod.apply_install(req_conflict, obs2)
            raise AssertionError("Expected Blocked on colliding WG peer IP")
        except wg_mod.Blocked:
            pass

        # R3 guard on rotate_server_key without confirm_r3
        req_rot_no = json.loads(json.dumps(req_b))
        req_rot_no["rotate_server_key"] = True
        try:
            wg_mod.apply_install(req_rot_no, obs2)
            raise AssertionError("Expected Blocked on WG rotate_server_key without confirm_r3")
        except wg_mod.Blocked:
            pass
        req_rot_ok = dict(req_rot_no, confirm_r3=True)
        assert wg_mod.apply_install(req_rot_ok, obs2) == "applied"
        obs3 = wg_mod.observe("wg-b", 51820)
        assert obs3["owner"]["config"]["server_public_key"] == k_srv2_pub


def test_wireguard_schema1_to_schema2_upgrade():
    import tempfile

    _, wg_mod = load_embedded_agents()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        wg_dir = root / "etc_wg"
        data_dir = root / "var_wg"
        sys_dir = root / "systemd"
        wg_dir.mkdir(parents=True, exist_ok=True)
        data_dir.mkdir(parents=True, exist_ok=True)
        (sys_dir / f"{wg_mod.WG_SERVICE}.d").mkdir(parents=True, exist_ok=True)

        wg_mod.WIREGUARD = wg_dir / "wg0.conf"
        wg_mod.RULESET = wg_dir / "pvm-node.nft"
        wg_mod.FIREWALL_UNIT = sys_dir / wg_mod.FIREWALL_SERVICE
        wg_mod.WG_DROP_IN = sys_dir / f"{wg_mod.WG_SERVICE}.d/20-pvm-node.conf"
        wg_mod.SYSCTL_CONF = root / "99-pvm-node.conf"
        wg_mod.FILES = (wg_mod.RULESET, wg_mod.FIREWALL_UNIT, wg_mod.WG_DROP_IN, wg_mod.WIREGUARD)
        wg_mod.ALL_FILES = (*wg_mod.FILES, wg_mod.SYSCTL_CONF)
        wg_mod.DATA = data_dir
        wg_mod.OWNER = data_dir / "owned.json"
        wg_mod.PENDING = data_dir / "pending.json"
        fwd_file = root / "ip_forward"
        fwd_file.write_text("1", encoding="ascii")
        wg_mod.FORWARDING = fwd_file

        k_leg_srv_priv = base64.b64encode(b"\x40" * 32).decode("ascii")
        k_leg_srv_pub = base64.b64encode(b"\x41" * 32).decode("ascii")
        k_leg_peer = base64.b64encode(b"\x42" * 32).decode("ascii")
        k_pc_a = base64.b64encode(b"\x43" * 32).decode("ascii")
        state = {"active": True}

        # Seed a legacy schema 1 WireGuard deployment
        wg_mod.WIREGUARD.write_text(
            "\n".join(
                [
                    "[Interface]",
                    f"PrivateKey = {k_leg_srv_priv}",
                    "ListenPort = 51820",
                    "",
                    "[Peer]",
                    f"PublicKey = {k_leg_peer}",
                    "AllowedIPs = 10.203.10.9/32",
                    "",
                ]
            ),
            encoding="ascii",
        )
        wg_mod.RULESET.write_text("table inet pvm_wg {}\n", encoding="ascii")
        wg_mod.FIREWALL_UNIT.write_text("[Unit]\n", encoding="ascii")
        wg_mod.WG_DROP_IN.write_text("[Service]\n", encoding="ascii")
        wg_mod.SYSCTL_CONF.write_bytes(wg_mod.SYSCTL_CONTENT)
        wg_mod.OWNER.write_text(
            json.dumps(
                {
                    "schema": 1,
                    "node_id": "wg-leg",
                    "protocol": "wireguard",
                    "machine_id": "0123456789abcdef0123456789abcdef",
                    "egress_interface": "eth0",
                    "plan_digest": "0" * 64,
                    "table": wg_mod.FIREWALL_TABLE,
                    "config": {
                        "protocol": "wireguard",
                        "revision": "wg-v1",
                        "listen_port": 51820,
                        "server_address": "10.203.10.1/24",
                        "ipv4_egress": True,
                        "source_cidr": "0.0.0.0/0",
                        "snat": True,
                        "mtu": 1420,
                    },
                    "files": {str(p): "seed" for p in wg_mod.FILES},
                }
            ),
            encoding="utf-8",
        )

        def fake_save(path: Path, data: bytes, mode: int):
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_bytes(data)

        def fake_run(*args, stdin=None, timeout=20, codes=(0,)):
            cmd = str(args[0])
            if cmd == wg_mod.WG:
                if args[1] == "genkey":
                    raise AssertionError("schema 1 -> 2 upgrade must preserve legacy WG server key without genkey")
                if args[1] == "pubkey":
                    assert (stdin or "").strip() == k_leg_srv_priv
                    return k_leg_srv_pub + "\n"
                if args[1] == "show":
                    if args[3] == "public-key":
                        return k_leg_srv_pub + "\n"
                    if args[3] == "allowed-ips":
                        _, peers = wg_mod._parse_existing_wg_conf(wg_mod.WIREGUARD.read_bytes())
                        return "\n".join(f"{p['public_key']}\t{p['allowed_ips']}" for p in peers)
                    if args[3] == "listen-port":
                        return "51820\n"
            elif cmd == wg_mod.IP:
                if "route" in args:
                    return json.dumps([{"dst": "default", "dev": "eth0", "metric": 100}])
                if "link" in args:
                    return json.dumps([{"ifname": "wg0"}]) if state["active"] else "[]"
                if "address" in args:
                    return json.dumps([{"ifname": "wg0", "addr_info": [{"local": "10.203.10.1", "prefixlen": 24}]}]) if state["active"] else "[]"
            elif cmd == wg_mod.SYSCTL:
                if "net.ipv4.ip_forward=1" in args:
                    fwd_file.write_text("1", encoding="ascii")
                elif "net.ipv4.ip_forward=0" in args:
                    fwd_file.write_text("0", encoding="ascii")
            elif cmd == wg_mod.SYSTEMCTL:
                if len(args) >= 2 and args[1] in ("enable", "start", "restart"):
                    state["active"] = True
                elif len(args) >= 2 and args[1] in ("disable", "stop"):
                    state["active"] = False
            elif cmd == "/usr/bin/ss":
                return "UNCONN 0 0 *:51820 *:*" if state["active"] else ""
            elif cmd == "/usr/sbin/modinfo":
                return "/lib/modules/wireguard.ko\n"
            return ""

        wg_mod.read_owned = lambda path, mode: Path(path).read_bytes()
        wg_mod.require_directory = lambda path, mode: Path(path).mkdir(parents=True, exist_ok=True)
        wg_mod.save = fake_save
        wg_mod.run = fake_run
        wg_mod.machine_id = lambda: "0123456789abcdef0123456789abcdef"
        wg_mod.platform.freedesktop_os_release = lambda: {"ID": "debian", "VERSION_ID": "12"}
        wg_mod.package_version = lambda name: "1.0.0"
        wg_mod.nft_observation = lambda: ("nft-all", "nft-wg" if state["active"] else None)
        wg_mod.unit_state = lambda name: {
            "LoadState": "loaded" if state["active"] else "not-found",
            "ActiveState": "active" if state["active"] else "inactive",
            "UnitFileState": "enabled" if state["active"] else "disabled",
            "FragmentPath": "",
            "DropInPaths": "",
        }
        wg_mod.validate_owned_files = lambda owner: True

        obs0 = wg_mod.observe("wg-leg", 51820)
        req_up = {
            "action": "install",
            "node_id": "wg-leg",
            "plan_digest": "e" * 64,
            "controller_id": "pc-a",
            "controller_label": "Desktop-A",
            "controller_peers": [
                {"id": "ctrl-pc-a", "name": "Desktop-A", "kind": "controller", "public_key": k_pc_a, "allowed_ips": "10.203.10.2/32"},
            ],
            "config": {
                "protocol": "wireguard",
                "revision": "wg-v2",
                "listen_port": 51820,
                "server_address": "10.203.10.1/24",
                "ipv4_egress": True,
                "source_cidr": "0.0.0.0/0",
                "snat": True,
                "mtu": 1420,
            },
        }
        assert wg_mod.apply_install(req_up, obs0) == "applied"
        obs1 = wg_mod.observe("wg-leg", 51820)
        assert obs1["owner"]["schema"] == 2
        assert obs1["owner"]["config"]["server_public_key"] == k_leg_srv_pub
        priv_after, peers_after = wg_mod._parse_existing_wg_conf(wg_mod.WIREGUARD.read_bytes())
        assert priv_after == k_leg_srv_priv
        assert {p["public_key"] for p in peers_after} == {k_leg_peer, k_pc_a}
        assert "legacy" in obs1["owner"]["controllers"]
        assert "pc-a" in obs1["owner"]["controllers"]


if __name__ == "__main__":
    test_singbox_multi_user_vless_and_hy2()
    test_wireguard_multi_peer_and_nftables()
    test_singbox_validate_owned_files_multi_user_and_pending_reconcile()
    test_singbox_schema2_server_keygen_partition_merge_and_r3()
    test_singbox_schema1_to_schema2_upgrade_and_hy2_cert_preserve()
    test_wireguard_schema2_server_keygen_partition_merge_and_r3()
    test_wireguard_schema1_to_schema2_upgrade()
    print("OK: all embedded remote agent offline contract tests passed.")
