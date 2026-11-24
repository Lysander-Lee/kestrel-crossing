"""Apple-styled Windows management interface for Personal VPN Manager."""

from __future__ import annotations

import argparse
import json
import os
import socket
import sqlite3
import tempfile
import threading
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter.font import Font

from .desktop_data import demo_workspace, load_workspace


# Apple macOS Light Design Tokens
CANVAS = "#f5f5f7"          # Cool Apple light grey-white ground
SIDEBAR = "#ececf1"         # Soft macOS sidebar ground
SIDEBAR_LINE = "#dcdce2"    # 1px hairline between sidebar and canvas
SIDEBAR_ACTIVE = "#dde8fb"  # Restrained blue active pill
SIDEBAR_HOVER = "#e3e3ea"
PAPER = "#ffffff"           # Unified surface
ROW_ALT = "#fbfbfd"         # Subtle zebra hover tint
INK = "#1d1d1f"             # Primary text
BODY = "#424245"            # Body text
MUTED = "#6e6e73"           # Secondary / meta text
SUBTLE = "#86868b"          # Tertiary caption text
LINE = "#e5e5ea"            # 1px hairline divider
BLUE = "#0071e3"            # Apple Blue primary accent
BLUE_DARK = "#0066cc"       # Active / hover Apple Blue
FOCUS = "#0071e3"
ORANGE = "#c93400"          # Heat / blocked status
GREEN = "#248a3d"           # Live / eligible / active status

VIEWS = {
    "workspace": ("工作区", "查看设备写入资格、汇总指标与近期执行记录。"),
    "nodes": ("节点", "查看纳管 VPS 节点、实测延迟带宽、配置修订与隔离测速。"),
    "plans": ("计划", "查看已保存计划的字段前后差异与审批摘要。"),
}
ACCESS_LABELS = {
    "eligible": "具备写入资格",
    "blocked": "当前无写入资格",
    "unbound": "尚未绑定交接账本",
    "unknown": "写入资格未知",
}
KIND_LABELS = {
    "multi-node": "通用多节点工作区",
    "lab01": "LAB-01 专属工作区",
    "simulator": "M1 模拟工作区",
}
RISK_LABELS = {"R1": "常规", "R2": "需审批"}
STATE_LABELS = {
    "planned": "未执行",
    "running": "执行中",
    "paused": "已暂停",
    "succeeded": "已完成",
    "failed": "失败",
    "cancelled": "已取消",
    "known": "已记录",
    "unknown": "未知",
    "absent": "未记录",
    "unobserved": "未采集",
    "enabled": "已启用",
    "disabled": "已停用",
    "configured": "已配置",
    "active": "活动",
    "retained": "旧节点保留",
    "closed": "已关闭",
    "prepared": "待审核",
    "switch_approved": "切换已批准",
    "switched": "已切换",
}
RESULT_LABELS = {
    "post_state_verified": "已验证执行后的状态",
    "post_state_unconfirmed": "执行后的状态尚未确认",
    "observation_inconclusive": "当前证据不足",
    "adapter_outcome_unknown": "执行结果未知",
    "adapter_baseline_changed": "执行前状态已变化",
    "operation_cancelled": "已取消操作",
}


def label_for(state) -> str:
    return STATE_LABELS.get(str(state), str(state) if state is not None else "—")


def time_label(value) -> str:
    if not isinstance(value, (int, float)):
        return "—"
    try:
        return datetime.fromtimestamp(value).strftime("%Y-%m-%d %H:%M")
    except (OverflowError, OSError, ValueError):
        return "—"


def difference_value(value) -> str:
    if value is None:
        return "—"
    if value is True:
        return "是"
    if value is False:
        return "否"
    if isinstance(value, str):
        return value
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return "、".join(value) or "无"
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def result_label(reason: str | None) -> str:
    return RESULT_LABELS.get(reason, reason or "—")


def format_probe_summary(node: dict) -> str:
    if "probe_ok" not in node:
        return "—"
    if not node.get("probe_ok"):
        return "测速失败"
    parts: list[str] = []
    if node.get("latency_ms") is not None:
        parts.append(f"{node['latency_ms']} ms")
    if node.get("download_mbps") is not None:
        parts.append(f"{node['download_mbps']} Mbps")
    return " · ".join(parts) or "已连通"


class Desktop:
    def __init__(self, root: tk.Tk, *, initial_path: Path | None = None, device: str | None = None):
        self.root = root
        self.device = device or socket.gethostname()
        self.current = "workspace"
        self.path: Path | None = None
        self.data: dict = {}
        self.tables: dict[str, ttk.Treeview] = {}
        self._plans_by_row: dict[str, dict] = {}
        self._nodes_by_row: dict[str, dict] = {}
        self._selected_plan: str | None = None
        self._selected_node: str | None = None
        self._nav: dict[str, tk.Button] = {}
        self._sub_server = None
        self._sub_timer_id: str | None = None
        self._probing_node: str | None = None

        self.source = tk.StringVar(master=root)
        self.subtitle = tk.StringVar(master=root)
        self.notice = tk.StringVar(master=root)
        self.root.title("Personal VPN Manager")
        self.root.geometry("1220x790")
        self.root.minsize(940, 620)
        self.root.configure(background=CANVAS)
        self._fonts()
        self._styles()
        self._layout()
        self.show_demo()
        if initial_path is not None:
            self.open_workspace(initial_path)

    def _fonts(self) -> None:
        self.normal = Font(root=self.root, family="Microsoft YaHei UI", size=10)
        self.small = Font(root=self.root, family="Microsoft YaHei UI", size=9)
        self.strong = Font(root=self.root, family="Microsoft YaHei UI", size=10, weight="bold")
        self.section = Font(root=self.root, family="Microsoft YaHei UI", size=12, weight="bold")
        self.heading = Font(root=self.root, family="Microsoft YaHei UI", size=22, weight="bold")
        self.number = Font(root=self.root, family="Segoe UI", size=24, weight="bold")

    def _styles(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(
            "Pvm.Treeview",
            font=self.normal,
            background=PAPER,
            foreground=INK,
            fieldbackground=PAPER,
            rowheight=36,
            borderwidth=0,
        )
        style.map(
            "Pvm.Treeview",
            background=[("selected", SIDEBAR_ACTIVE)],
            foreground=[("selected", BLUE_DARK)],
        )
        style.configure(
            "Pvm.Treeview.Heading",
            background=ROW_ALT,
            foreground=MUTED,
            font=self.small,
            padding=(10, 8),
            relief="flat",
        )
        style.map("Pvm.Treeview.Heading", background=[("active", CANVAS)])

        style.configure(
            "Pvm.TButton",
            font=self.small,
            padding=(12, 6),
            background=PAPER,
            foreground=INK,
            bordercolor=LINE,
            lightcolor=PAPER,
            darkcolor=PAPER,
            relief="flat",
        )
        style.map(
            "Pvm.TButton",
            background=[("active", CANVAS), ("disabled", ROW_ALT)],
            foreground=[("disabled", SUBTLE)],
        )

        style.configure(
            "PvmPrimary.TButton",
            font=self.strong,
            padding=(14, 6),
            background=BLUE,
            foreground=PAPER,
            bordercolor=BLUE,
            lightcolor=BLUE,
            darkcolor=BLUE,
            relief="flat",
        )
        style.map(
            "PvmPrimary.TButton",
            background=[("active", BLUE_DARK), ("disabled", LINE)],
            foreground=[("disabled", SUBTLE)],
        )

    def _text(self, parent, message="", *, variable=None, font=None, bg=CANVAS, fg=INK, **options):
        return tk.Label(
            parent,
            text=message,
            textvariable=variable,
            font=font or self.normal,
            bg=bg,
            fg=fg,
            anchor="w",
            **options,
        )

    def _layout(self) -> None:
        self._shell = tk.Frame(self.root, bg=CANVAS)
        self._shell.pack(fill="both", expand=True)
        self._shell.bind(
            "<Destroy>",
            lambda event: self._cleanup_resources() if event.widget is self._shell else None,
        )

        sidebar = tk.Frame(self._shell, bg=SIDEBAR, width=212)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        tk.Frame(self._shell, bg=SIDEBAR_LINE, width=1).pack(side="left", fill="y")

        brand = tk.Frame(sidebar, bg=SIDEBAR)
        brand.pack(fill="x", padx=20, pady=(26, 28))
        self._text(brand, "Personal VPN", font=self.section, bg=SIDEBAR, fg=INK).pack(fill="x")
        self._text(brand, "Manager", font=self.small, bg=SIDEBAR, fg=MUTED).pack(fill="x")

        for key, (caption, _) in VIEWS.items():
            button = tk.Button(
                sidebar,
                text=caption,
                command=lambda page=key: self.show(page),
                anchor="w",
                bg=SIDEBAR,
                fg=INK,
                font=self.strong,
                relief="flat",
                borderwidth=0,
                padx=14,
                pady=9,
                activebackground=SIDEBAR_HOVER,
                activeforeground=INK,
                highlightbackground=SIDEBAR,
                highlightcolor=FOCUS,
                highlightthickness=1,
                takefocus=True,
                cursor="hand2",
            )
            button.pack(fill="x", padx=12, pady=(0, 4))
            self._nav[key] = button

        tk.Button(
            sidebar,
            text="返回离线演示数据",
            command=self.show_demo,
            font=self.small,
            bg=SIDEBAR,
            fg=MUTED,
            relief="flat",
            borderwidth=0,
            padx=14,
            pady=10,
            activebackground=SIDEBAR_HOVER,
            activeforeground=INK,
            highlightbackground=SIDEBAR,
            highlightcolor=FOCUS,
            highlightthickness=1,
            takefocus=True,
            cursor="hand2",
        ).pack(side="bottom", fill="x", padx=12, pady=18)

        surface = tk.Frame(self._shell, bg=CANVAS)
        surface.pack(side="left", fill="both", expand=True)

        toolbar = tk.Frame(surface, bg=PAPER)
        toolbar.pack(fill="x")
        tk.Frame(surface, bg=LINE, height=1).pack(fill="x")

        self.export_clash_btn = ttk.Button(
            toolbar,
            text="导出 Clash 配置",
            style="PvmPrimary.TButton",
            command=self._on_export_clash,
            state="disabled",
        )
        self.export_clash_btn.pack(side="right", padx=(0, 20), pady=12)

        self.sub_clash_btn = ttk.Button(
            toolbar,
            text="本机订阅",
            style="Pvm.TButton",
            command=self._on_serve_clash,
            state="disabled",
        )
        self.sub_clash_btn.pack(side="right", padx=(0, 8), pady=12)

        self.add_node_btn = ttk.Button(
            toolbar,
            text="新增节点",
            style="Pvm.TButton",
            command=self._open_add_node_dialog,
            state="disabled",
        )
        self.add_node_btn.pack(side="right", padx=(0, 8), pady=12)

        ttk.Button(toolbar, text="打开工作区", style="Pvm.TButton", command=self._choose_workspace).pack(
            side="right", padx=(0, 8), pady=12
        )
        ttk.Button(toolbar, text="刷新", style="Pvm.TButton", command=self.refresh).pack(
            side="right", padx=(0, 8), pady=12
        )

        title_wrap = tk.Frame(toolbar, bg=PAPER)
        title_wrap.pack(side="left", fill="x", expand=True, padx=24, pady=10)
        self._text(title_wrap, variable=self.source, bg=PAPER, font=self.strong, fg=INK).pack(fill="x")
        self._text(title_wrap, variable=self.subtitle, bg=PAPER, font=self.small, fg=MUTED).pack(fill="x")

        notice = self._text(surface, variable=self.notice, font=self.small, fg=MUTED, bg=CANVAS, justify="left")
        notice.pack(side="bottom", fill="x", padx=28, pady=(4, 14))
        notice.bind("<Configure>", lambda event: notice.configure(wraplength=max(event.width - 4, 1)))

        self.content = tk.Frame(surface, bg=CANVAS)
        self.content.pack(fill="both", expand=True, padx=28, pady=(20, 6))
        self.root.bind("<Control-r>", lambda _event: self.refresh())

    def _cleanup_resources(self) -> None:
        if self._sub_timer_id is not None:
            try:
                self.root.after_cancel(self._sub_timer_id)
            except tk.TclError:
                pass
            self._sub_timer_id = None
        if self._sub_server is not None:
            try:
                self._sub_server.shutdown()
            except Exception:
                pass
            self._sub_server = None

    def _choose_workspace(self) -> None:
        selected = filedialog.askdirectory(parent=self.root, title="选择本地工作区目录", mustexist=True)
        if selected:
            self.open_workspace(Path(selected))

    def open_workspace(self, path: Path) -> bool:
        try:
            candidate = path.absolute()
            data = load_workspace(candidate, device=self.device)
        except (OSError, RuntimeError, ValueError, sqlite3.Error, ImportError) as exc:
            self.notice.set(f"无法打开工作区。{exc}。当前视图保持原数据。")
            return False
        if candidate != self.path:
            self._selected_plan = None
            self._selected_node = None
            self._cleanup_resources()
        self.path, self.data = candidate, data
        kind_label = KIND_LABELS.get(data.get("workspace_kind", ""), "本地只读工作区")
        self.source.set(candidate.name)
        self.subtitle.set(f"{kind_label}  ·  设备 {data.get('device') or self.device}")
        warnings = data.get("warnings") or []
        self.notice.set(f"来源  {candidate}" + (f"\n{'  '.join(warnings)}" if warnings else ""))
        self._update_toolbar_actions()
        self.show(self.current)
        return True

    def show_demo(self) -> None:
        self._cleanup_resources()
        self.path = None
        self._selected_plan = None
        self._selected_node = None
        self.data = demo_workspace()
        self.source.set("离线演示模式")
        self.subtitle.set("合成示例数据  ·  未加载本地真实工作区")
        self.notice.set("当前视图使用合成数据，可以点击右上角「打开工作区」加载本地工作区。")
        self._update_toolbar_actions()
        self.show(self.current)

    def refresh(self) -> None:
        if self.path is None:
            self.data = demo_workspace()
            self._update_toolbar_actions()
            self.show(self.current)
            self.notice.set("已刷新合成数据。")
        else:
            self.open_workspace(self.path)

    def _update_toolbar_actions(self) -> None:
        kind = self.data.get("workspace_kind")
        has_nodes = bool(self.data.get("nodes"))
        can_export = self.path is not None and kind in ("multi-node", "lab01") and has_nodes
        can_add = self.path is not None and kind == "multi-node"
        self.export_clash_btn.configure(state="normal" if can_export else "disabled")
        self.sub_clash_btn.configure(state="normal" if can_export else "disabled")
        self.add_node_btn.configure(state="normal" if can_add else "disabled")

    def _render_workspace_clash_yaml(self) -> str:
        if self.path is None:
            raise RuntimeError("请先打开本地工作区。")
        kind = self.data.get("workspace_kind")
        if kind == "multi-node":
            from .nodes import _resolve_native, load_all_node_specs, render_multi_node_clash_profile

            specs = load_all_node_specs(self.path)
            if not specs:
                raise RuntimeError("当前工作区还没有登记任何节点。")
            pairs: list[tuple[dict, bytes]] = []
            try:
                for spec in specs:
                    pairs.append((spec, _resolve_native(spec["client_key_ref"])))
                return render_multi_node_clash_profile(pairs)
            finally:
                pairs.clear()
        if kind == "lab01":
            from .lab01 import _resolve_native, render_clash_profile, validate_spec

            spec = json.loads((self.path / "lab01-spec.json").read_text(encoding="utf-8"))
            validate_spec(spec)
            client_key = _resolve_native({
                "logical_key_id": "lab01-windows-client",
                "version": 1,
                "kind": "wireguard-private-key",
                "fingerprint": None,
                "custody": "local",
            })
            try:
                return render_clash_profile(spec, client_key)
            finally:
                del client_key
        raise RuntimeError("当前工作区类型不支持 Clash 配置导出。")

    def export_clash(self) -> Path:
        if self.path is None:
            raise RuntimeError("请先打开本地工作区。")
        kind = self.data.get("workspace_kind")
        if kind == "multi-node":
            from .nodes import export_clash_to_workspace

            target = export_clash_to_workspace(self.path)
        elif kind == "lab01":
            content = self._render_workspace_clash_yaml()
            target = self.path / "vpn-lab01-clash.yaml"
            with tempfile.NamedTemporaryFile(dir=self.path, delete=False) as stream:
                staging = Path(stream.name)
                try:
                    stream.write(content.encode("utf-8"))
                    stream.flush()
                    os.fsync(stream.fileno())
                    stream.close()
                    os.replace(staging, target)
                finally:
                    stream.close()
                    staging.unlink(missing_ok=True)
        else:
            raise RuntimeError("当前工作区类型不支持 Clash 配置导出。")
        self.notice.set(f"已导出 Clash 配置：{target}")
        return target

    def _on_export_clash(self) -> None:
        try:
            target = self.export_clash()
        except Exception as exc:
            self.notice.set(f"导出 Clash 配置失败：{exc}")
            messagebox.showerror("导出失败", str(exc), parent=self.root)
            return
        messagebox.showinfo("导出完成", f"已导出独立 Clash Meta 配置文件：\n{target}", parent=self.root)

    def start_clash_subscription(self, *, timeout: float = 180.0, max_requests: int = 5) -> str:
        """Start a temporary 127.0.0.1 token-gated Clash subscription server and return its URL."""
        from .nodes import ClashSubscriptionServer

        yaml_text = self._render_workspace_clash_yaml()
        self._cleanup_resources()
        server = ClashSubscriptionServer(yaml_text, port=0, max_requests=max_requests).start()
        self._sub_server = server
        self._sub_timer_id = self.root.after(int(timeout * 1000), self._cleanup_resources)
        url = server.url
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(url)
        except tk.TclError:
            pass
        self.notice.set(
            f"已开启本机订阅（仅限 127.0.0.1，3 分钟或 5 次拉取后自动关闭，已复制链接）：\n{url}"
        )
        return url

    def _on_serve_clash(self) -> None:
        try:
            url = self.start_clash_subscription()
        except Exception as exc:
            self.notice.set(f"启动本机订阅失败：{exc}")
            messagebox.showerror("启动失败", str(exc), parent=self.root)
            return
        messagebox.showinfo(
            "本机订阅已就绪（已复制）",
            f"请在 Clash Verge Rev 新建订阅并粘贴链接（仅本机 127.0.0.1 可用，180 秒后自动失效）：\n\n{url}",
            parent=self.root,
        )

    def _selected_node_id(self) -> str | None:
        tree = self.tables.get("nodes")
        if tree is not None:
            sel = tree.selection()
            if sel and sel[0] in self._nodes_by_row:
                return self._nodes_by_row[sel[0]]["resource"]
        if self._selected_node:
            return self._selected_node
        nodes = self.data.get("nodes") or []
        return nodes[0]["resource"] if nodes else None

    def _on_probe_selected(self) -> None:
        if self.path is None or self.data.get("workspace_kind") != "multi-node":
            return
        node_id = self._selected_node_id()
        if not node_id:
            self.notice.set("请先选择一个节点再执行隔离测速。")
            return
        if self._probing_node is not None:
            self.notice.set(f"正在测速 {self._probing_node}，请稍候完成后再试。")
            return

        self._probing_node = node_id
        self.notice.set(f"正在隔离测速 {node_id}（临时 127.0.0.1 端口，零影响当前网络）...")
        ws_path = self.path

        def worker() -> None:
            try:
                from .nodes import _resolve_native, validate_node_spec
                from .probe import probe_node, save_probe_result

                node_dir = ws_path / "nodes" / node_id
                spec = json.loads((node_dir / "spec.json").read_text(encoding="utf-8"))
                validate_node_spec(spec)
                client_key = _resolve_native(spec["client_key_ref"])
                try:
                    result = probe_node(spec, client_key, speed_test=True)
                finally:
                    del client_key
                save_probe_result(node_dir, result)
                summary = (
                    f"{node_id} 隔离测速完成：出口 {result['egress_ip']} · "
                    f"{result['latency_ms']} ms · {result['download_mbps']} Mbps"
                    if result.get("ok")
                    else f"{node_id} 隔离测速失败：{result.get('error')}"
                )
            except Exception as exc:
                summary = f"{node_id} 隔离测速出错：{exc}"

            def finish() -> None:
                self._probing_node = None
                if self.path == ws_path:
                    self.open_workspace(ws_path)
                self.notice.set(summary)

            try:
                self.root.after(0, finish)
            except tk.TclError:
                self._probing_node = None

        threading.Thread(target=worker, daemon=True).start()

    def _open_node_form(self, *, title: str, initial: dict | None = None) -> None:
        if self.path is None or self.data.get("workspace_kind") != "multi-node":
            return
        from .adapters.ssh_runner import SshRunnerError, fetch_host_key, parse_ed25519_host_key
        from .nodes import NodeError, onboard_node, update_node_spec

        is_edit = initial is not None
        dialog = tk.Toplevel(self.root)
        dialog.title(title)
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.configure(background=PAPER)
        dialog.resizable(False, False)

        fields = {
            "node_id": tk.StringVar(master=dialog, value=initial.get("node_id", "") if is_edit else ""),
            "endpoint": tk.StringVar(master=dialog, value=initial.get("endpoint", "") if is_edit else ""),
            "ssh_user": tk.StringVar(master=dialog, value=initial.get("ssh_user", "root") if is_edit else "root"),
            "ssh_port": tk.StringVar(master=dialog, value=str(initial.get("ssh_port", 22)) if is_edit else "22"),
            "provider": tk.StringVar(master=dialog, value=initial.get("provider", "manual") if is_edit else "manual"),
            "region": tk.StringVar(master=dialog, value=initial.get("region", "") if is_edit else ""),
            "listen_port": tk.StringVar(master=dialog, value=str(initial.get("listen_port", 51820)) if is_edit else "51820"),
            "source_cidr": tk.StringVar(master=dialog, value=initial.get("source_cidr", "0.0.0.0/0") if is_edit else "0.0.0.0/0"),
            "host_key": tk.StringVar(master=dialog, value=initial.get("host_key", "") if is_edit else ""),
        }
        egress_var = tk.BooleanVar(master=dialog, value=bool(initial.get("ipv4_egress", True)) if is_edit else True)
        status_var = tk.StringVar(
            master=dialog,
            value="修改后保存，若核心网络参数变动将自动递增配置修订号。"
            if is_edit
            else "填写公网 IP 后可点击「抓取指纹」自动读取 Ed25519 主机公钥。",
        )

        form = tk.Frame(dialog, bg=PAPER, padx=22, pady=18)
        form.pack(fill="both", expand=True)

        rows = (
            ("节点名称 (node_id)", "node_id"),
            ("公网 IPv4", "endpoint"),
            ("SSH 用户名", "ssh_user"),
            ("SSH 端口", "ssh_port"),
            ("云厂商 (vultr / gcp / manual)", "provider"),
            ("地区备注 (如 Tokyo)", "region"),
            ("WireGuard 端口", "listen_port"),
            ("UDP 来源白名单 (0.0.0.0/0 或 /32)", "source_cidr"),
        )
        for idx, (label, key) in enumerate(rows):
            self._text(form, label, bg=PAPER, font=self.small, fg=MUTED).grid(
                row=idx, column=0, sticky="w", pady=4, padx=(0, 14)
            )
            entry = ttk.Entry(form, textvariable=fields[key], width=42)
            if is_edit and key == "node_id":
                entry.configure(state="disabled")
            entry.grid(row=idx, column=1, columnspan=2, sticky="ew", pady=4)

        hk_row = len(rows)
        self._text(form, "SSH 主机公钥 (ssh-ed25519)", bg=PAPER, font=self.small, fg=MUTED).grid(
            row=hk_row, column=0, sticky="w", pady=4, padx=(0, 14)
        )
        ttk.Entry(form, textvariable=fields["host_key"], width=32).grid(row=hk_row, column=1, sticky="ew", pady=4)

        def on_fetch_host_key() -> None:
            try:
                port = int(fields["ssh_port"].get().strip() or "22")
                scanned = fetch_host_key(fields["endpoint"].get().strip(), ssh_port=port)
                fields["host_key"].set(scanned["host_key"])
                status_var.set(f"已抓取公钥，请核对指纹：{scanned['fingerprint']}")
            except (ValueError, SshRunnerError) as exc:
                status_var.set(f"抓取失败：{exc}")

        ttk.Button(form, text="抓取指纹", style="Pvm.TButton", command=on_fetch_host_key).grid(
            row=hk_row, column=2, sticky="e", padx=(8, 0), pady=4
        )
        tk.Checkbutton(
            form,
            text="开启 IPv4 公网出口转发与 SNAT（默认开启，自动隔离内网与 Metadata）",
            variable=egress_var,
            bg=PAPER,
            fg=INK,
            activebackground=PAPER,
            font=self.normal,
        ).grid(row=hk_row + 1, column=0, columnspan=3, sticky="w", pady=(10, 4))

        self._text(form, variable=status_var, bg=PAPER, fg=MUTED, font=self.small, wraplength=460).grid(
            row=hk_row + 2, column=0, columnspan=3, sticky="w", pady=(4, 12)
        )

        def on_save() -> None:
            try:
                ssh_port = int(fields["ssh_port"].get().strip() or "22")
                wg_port = int(fields["listen_port"].get().strip() or "51820")
                if is_edit:
                    spec = update_node_spec(
                        self.path,
                        fields["node_id"].get().strip(),
                        endpoint=fields["endpoint"].get().strip(),
                        ssh_user=fields["ssh_user"].get().strip() or "root",
                        ssh_port=ssh_port,
                        provider=fields["provider"].get().strip() or "manual",
                        region=fields["region"].get().strip(),
                        listen_port=wg_port,
                        source_cidr=fields["source_cidr"].get().strip() or "0.0.0.0/0",
                        ipv4_egress=bool(egress_var.get()),
                        host_key=fields["host_key"].get().strip() or None,
                    )
                    notice_msg = f"已原地更新节点 {spec['node_id']}（{spec['endpoint']}:{spec['listen_port']}，修订 {spec['revision']}）。"
                else:
                    spec = onboard_node(
                        self.path,
                        node_id=fields["node_id"].get().strip(),
                        endpoint=fields["endpoint"].get().strip(),
                        ssh_user=fields["ssh_user"].get().strip() or "root",
                        ssh_port=ssh_port,
                        provider=fields["provider"].get().strip() or "manual",
                        region=fields["region"].get().strip(),
                        listen_port=wg_port,
                        source_cidr=fields["source_cidr"].get().strip() or "0.0.0.0/0",
                        ipv4_egress=bool(egress_var.get()),
                        host_key=fields["host_key"].get().strip() or None,
                        do_fetch_host_key=False,
                    )
                    fp = parse_ed25519_host_key(spec["host_key"])["fingerprint"]
                    notice_msg = f"已登记节点 {spec['node_id']}（子网 {spec['server_address']}，主机指纹 {fp}）。"
            except (ValueError, NodeError, SshRunnerError) as exc:
                status_var.set(f"保存失败：{exc}")
                return
            dialog.destroy()
            self.refresh()
            self.notice.set(notice_msg)

        buttons = tk.Frame(form, bg=PAPER)
        buttons.grid(row=hk_row + 3, column=0, columnspan=3, sticky="e")
        ttk.Button(buttons, text="取消", style="Pvm.TButton", command=dialog.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(buttons, text="保存", style="PvmPrimary.TButton", command=on_save).pack(side="right")

    def _open_add_node_dialog(self) -> None:
        self._open_node_form(title="新增 VPS 节点（通用 Linux）")

    def _open_edit_node_dialog(self) -> None:
        if self.path is None or self.data.get("workspace_kind") != "multi-node":
            return
        node_id = self._selected_node_id()
        if not node_id:
            self.notice.set("请先选择一个节点再编辑。")
            return
        spec_path = self.path / "nodes" / node_id / "spec.json"
        if not spec_path.is_file():
            self.notice.set(f"未找到节点 {node_id} 的配置文件。")
            return
        initial = json.loads(spec_path.read_text(encoding="utf-8"))
        self._open_node_form(title=f"编辑节点 · {node_id}", initial=initial)

    def _heading(self, title, note) -> None:
        self._text(self.content, title, font=self.heading, fg=INK).pack(fill="x")
        self._text(self.content, note, fg=MUTED).pack(fill="x", pady=(2, 16))

    def show(self, page: str) -> None:
        if page not in VIEWS:
            return
        self.current = page
        for child in self.content.winfo_children():
            child.destroy()
        self.tables.clear()
        for key, button in self._nav.items():
            if key == page:
                button.configure(bg=SIDEBAR_ACTIVE, fg=BLUE_DARK, highlightbackground=SIDEBAR_ACTIVE)
            else:
                button.configure(bg=SIDEBAR, fg=INK, highlightbackground=SIDEBAR)
        self._heading(*VIEWS[page])
        {"workspace": self._workspace_page, "nodes": self._nodes_page, "plans": self._plans_page}[page]()

    def _panel(self, parent):
        return tk.Frame(parent, bg=PAPER, highlightbackground=LINE, highlightthickness=1)

    def _stats(self) -> None:
        """Unified white summary bar with 1px hairline vertical dividers (Apple style)."""
        panel = self._panel(self.content)
        panel.pack(fill="x", pady=(0, 18))

        access = self.data.get("access")
        qualification = ACCESS_LABELS.get(access, "写入资格未知")
        qual_color = GREEN if access == "eligible" else ORANGE if access == "blocked" else MUTED
        epoch = self.data.get("epoch") or "—"

        items = (
            ("节点", str(len(self.data["nodes"])), INK, None),
            ("已保存计划", str(len(self.data["plans"])), INK, None),
            ("执行任务", str(len(self.data["jobs"])), INK, None),
            ("写入资格", qualification, qual_color, f"设备 {self.data.get('device') or '—'} · 代际 {epoch}"),
        )
        for index, (label, val, fg, sub) in enumerate(items):
            if index > 0:
                tk.Frame(panel, bg=LINE, width=1).pack(side="left", fill="y", pady=12)
            cell = tk.Frame(panel, bg=PAPER)
            cell.pack(side="left", fill="both", expand=True, padx=18, pady=12)
            self._text(cell, label, font=self.small, bg=PAPER, fg=MUTED).pack(fill="x")
            val_font = self.section if sub is not None else self.number
            self._text(cell, val, font=val_font, bg=PAPER, fg=fg).pack(fill="x", pady=(4, 0))
            if sub is not None:
                self._text(cell, sub, font=self.small, bg=PAPER, fg=SUBTLE).pack(fill="x", pady=(2, 0))

    def _workspace_page(self) -> None:
        self._stats()
        self._text(self.content, "最近执行记录", font=self.section, fg=INK).pack(fill="x", pady=(0, 8))
        columns = (
            ("resource", "对象", 160),
            ("state", "结果", 110),
            ("time", "更新时间", 150),
            ("reason", "说明", 230),
            ("id", "任务 ID", 190),
        )
        rows = [
            (
                job.get("resource", "—"),
                label_for(job.get("state")),
                time_label(job.get("updated_at") or job.get("started_at")),
                result_label(job.get("reason")),
                job.get("id", "—"),
            )
            for job in self.data["jobs"]
        ]
        self._table(self.content, "jobs", columns, rows, empty="暂无执行任务。")

    def _nodes_page(self) -> None:
        self._nodes_by_row.clear()
        is_multi = self.path is not None and self.data.get("workspace_kind") == "multi-node"
        has_nodes = bool(self.data["nodes"])
        columns = (
            ("resource", "节点", 145),
            ("provider", "供应商", 95),
            ("region", "地区", 105),
            ("status", "状态", 95),
            ("endpoint", "Endpoint", 185),
            ("probe", "实测延迟 / 带宽", 165),
            ("revision", "修订", 125),
        )
        rows = [
            (
                item["resource"],
                item.get("provider") or "—",
                item.get("region") or "—",
                label_for(item.get("status")),
                item.get("endpoint") or "—",
                format_probe_summary(item),
                item["revision"] if item.get("revision") is not None else "—",
            )
            for item in self.data["nodes"]
        ]

        header_actions = None
        if is_multi:
            header_actions = [
                ("编辑节点", self._open_edit_node_dialog, has_nodes),
                ("隔离测速", self._on_probe_selected, has_nodes),
            ]
        tree = self._table(
            self.content,
            "nodes",
            columns,
            rows,
            empty="此工作区暂无节点记录。",
            panel_note="状态来自本地只读记录；「隔离测速」仅使用临时 127.0.0.1 端口，不修改当前网络。",
            header_actions=header_actions,
        )
        for row, node in zip(tree.get_children(), self.data["nodes"], strict=True):
            self._nodes_by_row[row] = node
        tree.bind("<<TreeviewSelect>>", self._on_node_select)
        selected = next(
            (row for row, node in self._nodes_by_row.items() if node.get("resource") == self._selected_node),
            next(iter(self._nodes_by_row), None),
        )
        if selected is not None:
            tree.selection_set(selected)
            tree.focus(selected)

    def _on_node_select(self, _event=None) -> None:
        tree = self.tables.get("nodes")
        if tree is None:
            return
        sel = tree.selection()
        if sel and sel[0] in self._nodes_by_row:
            self._selected_node = self._nodes_by_row[sel[0]]["resource"]

    def _plans_page(self) -> None:
        self._plans_by_row.clear()
        columns = (
            ("node", "对象", 150),
            ("risk", "风险", 80),
            ("result", "结果", 110),
            ("time", "保存时间", 160),
            ("id", "计划 ID", 220),
        )
        plans = self.data["plans"]
        rows = [
            (
                plan.get("resource", "—"),
                RISK_LABELS.get(plan.get("risk"), "—"),
                label_for((plan.get("result") or {}).get("state", "planned")),
                time_label(plan.get("created_at")),
                plan.get("id", "—"),
            )
            for plan in plans
        ]
        tree = self._table(self.content, "plans", columns, rows, empty="此工作区暂无已保存的计划。", height=5)
        for row, plan in zip(tree.get_children(), plans, strict=True):
            self._plans_by_row[row] = plan

        detail = self._panel(self.content)
        detail.pack(fill="both", expand=True, pady=(12, 0))
        self._text(detail, "计划详情", bg=PAPER, font=self.section, fg=INK).pack(fill="x", padx=16, pady=(10, 4))
        tk.Frame(detail, bg=LINE, height=1).pack(fill="x")
        scrollbar = ttk.Scrollbar(detail)
        scrollbar.pack(side="right", fill="y", padx=(0, 4), pady=4)
        self.plan_detail = tk.Text(
            detail,
            wrap="word",
            font=self.normal,
            bg=PAPER,
            fg=BODY,
            relief="flat",
            borderwidth=0,
            padx=16,
            pady=10,
            yscrollcommand=scrollbar.set,
            highlightthickness=0,
            height=6,
            takefocus=True,
        )
        self.plan_detail.pack(side="left", fill="both", expand=True)
        scrollbar.configure(command=self.plan_detail.yview)
        tree.bind("<<TreeviewSelect>>", self._display_plan)
        selected = next(
            (row for row, plan in self._plans_by_row.items() if plan.get("id") == self._selected_plan),
            None,
        )
        if selected is None:
            selected = next(iter(self._plans_by_row), None)
        if selected is not None:
            tree.selection_set(selected)
            tree.focus(selected)
        self._display_plan()

    def _display_plan(self, _event=None) -> None:
        tree = self.tables.get("plans")
        selected = tree.selection() if tree is not None else ()
        plan = self._plans_by_row.get(selected[0]) if selected else None
        self.plan_detail.configure(state="normal")
        self.plan_detail.delete("1.0", "end")
        if plan is None:
            self.plan_detail.insert("1.0", "选择一个已保存的计划查看改动。")
        else:
            self._selected_plan = plan.get("id")
            result = plan.get("result") or {}
            fields = {
                "enabled": "服务启用",
                "endpoint": "Endpoint",
                "identity": "公开身份",
                "peers": "客户端名单",
                "action": "操作",
                "revision": "配置修订",
                "source_cidr": "放行来源",
                "server_address": "服务端隧道地址",
                "peer_address": "客户端隧道地址",
                "wg0_exists": "WireGuard 接口",
                "ipv4_forwarding": "IPv4 转发",
            }
            risk = plan.get("risk")
            lines = [
                f"对象  {plan.get('resource', '—')}    ·    风险  {risk or '—'}  {RISK_LABELS.get(risk, '')}",
                f"执行结果  {label_for(result.get('state', 'planned'))}    ·    有效期至  {time_label(plan.get('expires_at'))}",
            ]
            if result.get("reason"):
                lines.append(f"结果说明  {result_label(result['reason'])}")
            if plan.get("digest"):
                lines.append(f"计划摘要  {plan['digest']}")
            lines.append("")
            changes = plan.get("changes")
            if changes:
                for change in changes:
                    field = change["field"]
                    before, after = (difference_value(change[k]) for k in ("before", "after"))
                    lines.extend((f"{fields.get(field, field)}", f"  之前  {before}", f"  之后  {after}"))
            else:
                lines.append("此计划未保存逐字段差异。")
            self.plan_detail.insert("1.0", "\n".join(lines))
        self.plan_detail.configure(state="disabled")

    def _table(
        self,
        parent,
        key,
        columns,
        rows,
        *,
        empty,
        height=8,
        panel_note: str | None = None,
        header_actions: list[tuple[str, object, bool]] | None = None,
    ):
        panel = self._panel(parent)
        panel.pack(fill="both", expand=True)
        if panel_note or header_actions:
            bar = tk.Frame(panel, bg=PAPER)
            bar.pack(fill="x", padx=14, pady=9)
            if header_actions:
                for label, cmd, enabled in header_actions:
                    ttk.Button(
                        bar,
                        text=label,
                        style="Pvm.TButton",
                        command=cmd,
                        state="normal" if enabled else "disabled",
                    ).pack(side="right", padx=(8, 0))
            if panel_note:
                self._text(bar, panel_note, font=self.small, bg=PAPER, fg=MUTED).pack(
                    side="left", fill="x", expand=True
                )
            tk.Frame(panel, bg=LINE, height=1).pack(fill="x")

        if not rows:
            self._text(panel, empty, bg=PAPER, fg=MUTED).pack(fill="x", padx=16, pady=12)
        names = [column[0] for column in columns]
        tree = ttk.Treeview(
            panel,
            columns=names,
            show="headings",
            style="Pvm.Treeview",
            selectmode="browse",
            height=height,
        )
        scroll = ttk.Scrollbar(panel, orient="vertical", command=tree.yview)
        horizontal = ttk.Scrollbar(panel, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=scroll.set, xscrollcommand=horizontal.set)
        horizontal.pack(side="bottom", fill="x")
        scroll.pack(side="right", fill="y")
        tree.pack(side="left", fill="both", expand=True)
        for name, caption, width in columns:
            tree.heading(name, text=caption, anchor="w")
            tree.column(name, minwidth=max(60, width // 2), width=width, anchor="w")
        tree.tag_configure("stripe", background=ROW_ALT)
        for index, row in enumerate(rows):
            tree.insert("", "end", values=row, tags=("stripe",) if index % 2 else ())
        self.tables[key] = tree
        return tree


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Open the Personal VPN Manager desktop interface.")
    parser.add_argument("--workspace", type=Path, help="Open an existing workspace; otherwise start in demonstration mode.")
    parser.add_argument("--device", default=socket.gethostname(), help="Local device name used when checking write eligibility.")
    args = parser.parse_args(argv)
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        parser.exit(2, f"无法打开桌面窗口。{exc}\n")
    Desktop(root, initial_path=args.workspace, device=args.device)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
