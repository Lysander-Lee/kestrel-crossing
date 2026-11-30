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
    sb_mod.os.path.lexists = lambda path: path in files
    owner = {"node_id": "us-01", "config": desired, "singbox_bin": singbox_bin}
    assert sb_mod.validate_owned_files(owner) is True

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


if __name__ == "__main__":
    test_singbox_multi_user_vless_and_hy2()
    test_wireguard_multi_peer_and_nftables()
    test_singbox_validate_owned_files_multi_user_and_pending_reconcile()
    print("OK: all embedded remote agent offline contract tests passed.")
