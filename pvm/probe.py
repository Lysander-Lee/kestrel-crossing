"""Zero-network-impact isolated Mihomo probe and speedtest service."""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path


class ProbeError(RuntimeError):
    """Safe diagnostic when isolated probing cannot start or fails."""


def find_mihomo_executable() -> str:
    """Locate the local Clash Meta / Mihomo binary."""
    for candidate in (("verge-mihomo.exe", "mihomo.exe", "mihomo") if sys.platform == "win32" else ("mihomo", "verge-mihomo")):
        found = shutil.which(candidate)
        if found:
            return found
    if sys.platform == "win32":
        candidates = [Path(r"C:\Program Files\Clash Verge\verge-mihomo.exe")]
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            candidates.append(Path(local_app) / "Programs" / "Clash Verge" / "verge-mihomo.exe")
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)
    raise ProbeError("Clash Mihomo executable (verge-mihomo / mihomo) was not found.")


def _find_country_mmdb() -> Path | None:
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA")
        if appdata:
            mmdb = Path(appdata) / "io.github.clash-verge-rev.clash-verge-rev" / "Country.mmdb"
            if mmdb.is_file():
                return mmdb
    return None


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def build_isolated_probe_config(
    spec: dict,
    client_private_key: bytes,
    *,
    port: int,
    interface_name: str | None = None,
) -> str:
    """Render a minimal loopback-only Mihomo config (no TUN, no system proxy changes)."""
    if type(port) is not int or not (1 <= port <= 65535):
        raise ProbeError("Invalid loopback probe port.")
    if not isinstance(client_private_key, bytes) or len(client_private_key) != 32 or not any(client_private_key):
        raise ProbeError("Invalid client WireGuard private key.")
    peer_ip = str(ipaddress.IPv4Interface(spec["peer_address"]).ip)
    priv_b64 = base64.b64encode(client_private_key).decode("ascii")
    iface_line = ""
    if interface_name:
        sanitized = interface_name.replace('"', "").strip()
        if sanitized:
            iface_line = f'interface-name: "{sanitized}"\n'
    listen_port = int(spec.get("listen_port", 51820))
    node_id = spec["node_id"]
    cfg = (
        f"{iface_line}"
        f"mixed-port: {port}\n"
        "allow-lan: false\n"
        "mode: rule\n"
        "log-level: info\n"
        "ipv6: false\n"
        "dns:\n"
        "  enable: true\n"
        "  enhanced-mode: redir-host\n"
        "  nameserver:\n"
        "    - 223.5.5.5\n"
        "    - 119.29.29.29\n"
        "  fallback:\n"
        "    - 1.1.1.1\n"
        "    - 8.8.8.8\n"
        "proxies:\n"
        f'  - name: "{node_id}"\n'
        "    type: wireguard\n"
        f'    server: {spec["endpoint"]}\n'
        f"    port: {listen_port}\n"
        f"    ip: {peer_ip}\n"
        f'    public-key: "{spec["server_public_key"]}"\n'
        f'    private-key: "{priv_b64}"\n'
        "    mtu: 1420\n"
        "    udp: true\n"
        "    remote-dns-resolve: true\n"
        "    dns:\n"
        "      - 1.1.1.1\n"
        "      - 8.8.8.8\n"
        "proxy-groups:\n"
        '  - name: "Personal VPN"\n'
        "    type: select\n"
        "    proxies:\n"
        f'      - "{node_id}"\n'
        "rules:\n"
        "  - MATCH,Personal VPN\n"
    )
    del priv_b64
    return cfg


def probe_node(
    spec: dict,
    client_private_key: bytes,
    *,
    speed_test: bool = True,
    download_bytes: int = 5_000_000,
    interface_name: str | None = None,
    mihomo_exe: str | None = None,
    timeout: float = 15.0,
    ip_url: str = "https://api.ipify.org",
    latency_url: str = "https://www.google.com/generate_204",
    download_url: str | None = None,
    clock=time.time,
) -> dict:
    """Measure node egress IP, HTTPS latency, and download throughput in an isolated port."""
    node_id = spec["node_id"]
    endpoint = f"{spec['endpoint']}:{spec.get('listen_port', 51820)}"
    exe = mihomo_exe or find_mihomo_executable()
    port = _free_loopback_port()
    config_yaml = build_isolated_probe_config(spec, client_private_key, port=port, interface_name=interface_name)
    dl_target = download_url or f"https://speed.cloudflare.com/__down?bytes={int(download_bytes)}"

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    with tempfile.TemporaryDirectory(prefix="pvm-probe-") as td:
        td_path = Path(td)
        mmdb = _find_country_mmdb()
        if mmdb is not None:
            shutil.copy2(mmdb, td_path / "Country.mmdb")
        cfg_path = td_path / "config.yaml"
        cfg_path.write_text(config_yaml, encoding="utf-8")

        proc = subprocess.Popen(
            [exe, "-d", td, "-f", str(cfg_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            creationflags=creationflags,
        )
        try:
            ready = False
            deadline = time.monotonic() + min(timeout, 10.0)
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                        ready = True
                        break
                except OSError:
                    time.sleep(0.2)
            if not ready:
                return {
                    "ok": False,
                    "node_id": node_id,
                    "endpoint": endpoint,
                    "egress_ip": None,
                    "latency_ms": None,
                    "download_mbps": None,
                    "download_mibs": None,
                    "probed_at": int(clock()),
                    "error": "Isolated Mihomo probe process did not open its local port.",
                }

            proxy_url = f"http://127.0.0.1:{port}"
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
            )
            egress_ip = opener.open(ip_url, timeout=timeout).read().decode("utf-8", errors="replace").strip()

            samples_ms: list[float] = []
            for _ in range(3):
                t0 = time.perf_counter()
                with opener.open(latency_url, timeout=timeout) as resp:
                    resp.read()
                samples_ms.append((time.perf_counter() - t0) * 1000.0)
            latency_ms = int(round(sum(samples_ms) / len(samples_ms)))

            dl_mibs = None
            dl_mbps = None
            if speed_test:
                req = urllib.request.Request(dl_target, headers={"User-Agent": "curl/8.7.1"})
                t0 = time.perf_counter()
                total = 0
                with opener.open(req, timeout=max(timeout, 35.0)) as resp:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                elapsed = max(time.perf_counter() - t0, 1e-6)
                dl_mibs = round((total / (1024 * 1024)) / elapsed, 2)
                dl_mbps = round((total * 8 / 1_000_000) / elapsed, 2)

            return {
                "ok": True,
                "node_id": node_id,
                "endpoint": endpoint,
                "egress_ip": egress_ip,
                "latency_ms": latency_ms,
                "download_mbps": dl_mbps,
                "download_mibs": dl_mibs,
                "probed_at": int(clock()),
                "error": None,
            }
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return {
                "ok": False,
                "node_id": node_id,
                "endpoint": endpoint,
                "egress_ip": None,
                "latency_ms": None,
                "download_mbps": None,
                "download_mibs": None,
                "probed_at": int(clock()),
                "error": str(exc),
            }
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
            if proc.stdout is not None:
                proc.stdout.close()


def save_probe_result(node_dir: Path, result: dict) -> Path:
    """Persist public probe telemetry under nodes/<node_id>/probe.json atomically."""
    target = Path(node_dir) / "probe.json"
    payload = (
        json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("utf-8")
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as stream:
        staging = Path(stream.name)
        try:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            os.replace(staging, target)
        finally:
            stream.close()
            staging.unlink(missing_ok=True)
    return target


def load_probe_result(node_dir: Path) -> dict | None:
    path = Path(node_dir) / "probe.json"
    if path.is_symlink() or not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None
