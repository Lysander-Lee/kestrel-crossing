"""Read-only Windows management prototype."""

from __future__ import annotations

import argparse
import json
import socket
import sqlite3
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter.font import Font

from .desktop_data import demo_workspace, load_workspace


CANVAS = "#f3f5f9"
PAPER = "#ffffff"
INK = "#17263a"
MUTED = "#506078"
LINE = "#dce3ed"
NAVY = "#142337"
NAV_ACTIVE = "#2c4260"
NAV_TEXT = "#eaf0fa"
BLUE = "#244cc7"
FOCUS = "#6b90ff"
ORANGE = "#994721"
GREEN = "#126451"

VIEWS = {
    "workspace": ("工作区", "查看设备资格和最近的执行结果。"),
    "nodes": ("节点", "查看本地保存的节点、供应商和配置修订。"),
    "plans": ("计划", "查看已保存的变更差异和执行结果。"),
}
ACCESS_LABELS = {
    "eligible": "具备写入资格", "blocked": "当前无写入资格",
    "unbound": "尚未绑定交接账本", "unknown": "写入资格未知",
}
RISK_LABELS = {"R1": "常规", "R2": "需审批"}
STATE_LABELS = {
    "planned": "未执行", "running": "执行中", "paused": "已暂停",
    "succeeded": "已完成", "failed": "失败", "cancelled": "已取消",
    "known": "已记录", "unknown": "未知", "absent": "未记录", "unobserved": "未采集",
    "enabled": "已启用", "disabled": "已停用", "configured": "已配置",
    "active": "活动", "retained": "旧节点保留", "closed": "已关闭",
    "prepared": "待审核", "switch_approved": "切换已批准", "switched": "已切换",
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


class Desktop:
    def __init__(self, root: tk.Tk, *, initial_path: Path | None = None, device: str | None = None):
        self.root = root
        self.device = device or socket.gethostname()
        self.current = "workspace"
        self.path: Path | None = None
        self.data: dict = {}
        self.tables: dict[str, ttk.Treeview] = {}
        self._plans_by_row: dict[str, dict] = {}
        self._selected_plan: str | None = None
        self._nav: dict[str, tk.Button] = {}

        self.source = tk.StringVar(master=root)
        self.notice = tk.StringVar(master=root)
        self.root.title("Personal VPN Manager · Windows 管理端")
        self.root.geometry("1180x770")
        self.root.minsize(900, 610)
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
        self.section = Font(root=self.root, family="Microsoft YaHei UI", size=13, weight="bold")
        self.heading = Font(root=self.root, family="Microsoft YaHei UI", size=23, weight="bold")
        self.number = Font(root=self.root, family="Segoe UI", size=26, weight="bold")

    def _styles(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("Pvm.Treeview", font=self.normal, background=PAPER, foreground=INK,
                        fieldbackground=PAPER, rowheight=33, borderwidth=0)
        style.map("Pvm.Treeview", background=[("selected", "#e5edff")], foreground=[("selected", "#102e82")])
        style.configure("Pvm.Treeview.Heading", background="#edf1f7", foreground=MUTED,
                        font=self.strong, padding=(9, 7), relief="flat")
        style.map("Pvm.Treeview.Heading", background=[("active", "#e4eaf4")])
        style.configure("Pvm.TButton", font=self.strong, padding=(13, 7), background=PAPER,
                        foreground=BLUE, bordercolor=LINE, lightcolor=LINE, darkcolor=LINE)
        style.map("Pvm.TButton", background=[("active", "#eaf0ff"), ("focus", "#eaf0ff")])

    def _text(self, parent, message="", *, variable=None, font=None, bg=CANVAS, fg=INK, **options):
        return tk.Label(parent, text=message, textvariable=variable, font=font or self.normal,
                        bg=bg, fg=fg, anchor="w", **options)

    def _layout(self) -> None:
        sidebar = tk.Frame(self.root, bg=NAVY, width=198)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        self._text(sidebar, "Personal VPN\nManager", font=self.section, bg=NAVY, fg=NAV_TEXT,
                   justify="left").pack(fill="x", padx=22, pady=(27, 35))
        for key, (caption, _) in VIEWS.items():
            button = tk.Button(sidebar, text=caption, command=lambda page=key: self.show(page),
                               anchor="w", bg=NAVY, fg=NAV_TEXT, font=self.strong, relief="flat",
                               borderwidth=0, padx=16, pady=10, activebackground=NAV_ACTIVE,
                               activeforeground=NAV_TEXT, highlightbackground=NAVY,
                               highlightcolor=FOCUS, highlightthickness=1, takefocus=True)
            button.pack(fill="x", padx=12, pady=(0, 4))
            self._nav[key] = button
        tk.Button(sidebar, text="打开演示数据", command=self.show_demo, font=self.small, bg=NAVY,
                  fg=NAV_TEXT, relief="flat", borderwidth=0, padx=12, pady=10,
                  activebackground=NAV_ACTIVE, activeforeground=NAV_TEXT,
                  highlightbackground=NAVY, highlightcolor=FOCUS, highlightthickness=1,
                  takefocus=True).pack(side="bottom", fill="x", padx=13, pady=20)

        surface = tk.Frame(self.root, bg=CANVAS)
        surface.pack(side="left", fill="both", expand=True)
        toolbar = tk.Frame(surface, bg=PAPER, highlightbackground=LINE, highlightthickness=1)
        toolbar.pack(fill="x")
        ttk.Button(toolbar, text="刷新", style="Pvm.TButton", command=self.refresh).pack(
            side="right", padx=(0, 18), pady=11)
        ttk.Button(toolbar, text="打开工作区", style="Pvm.TButton", command=self._choose_workspace).pack(
            side="right", padx=(0, 9), pady=11)
        self.export_clash_btn = ttk.Button(
            toolbar, text="导出 Clash 配置", style="Pvm.TButton", command=self._on_export_clash, state="disabled",
        )
        self.export_clash_btn.pack(side="right", padx=(0, 9), pady=11)
        self.add_node_btn = ttk.Button(
            toolbar, text="新增节点", style="Pvm.TButton", command=self._open_add_node_dialog, state="disabled",
        )
        self.add_node_btn.pack(side="right", padx=(0, 9), pady=11)
        self._text(toolbar, variable=self.source, bg=PAPER, font=self.strong).pack(
            side="left", fill="x", expand=True, padx=22)
        notice = self._text(surface, variable=self.notice, font=self.small, fg=MUTED, justify="left")
        notice.pack(side="bottom", fill="x", padx=24, pady=(3, 11))
        notice.bind("<Configure>", lambda event: notice.configure(wraplength=max(event.width - 4, 1)))
        self.content = tk.Frame(surface, bg=CANVAS)
        self.content.pack(fill="both", expand=True, padx=24, pady=(18, 3))
        self.root.bind("<Control-r>", lambda _event: self.refresh())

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
        self.path, self.data = candidate, data
        self.source.set(f"{candidate.name}  /  只读工作区")
        warnings = data.get("warnings") or []
        self.notice.set(f"来源  {candidate}" + (f"\n{'  '.join(warnings)}" if warnings else ""))
        self._update_toolbar_actions()
        self.show(self.current)
        return True

    def show_demo(self) -> None:
        self.path = None
        self._selected_plan = None
        self.data = demo_workspace()
        self.source.set("离线演示  /  合成数据")
        self.notice.set("当前视图使用合成数据，可以打开本地工作区查看已保存的记录。")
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
        can_export = self.path is not None and kind in ("multi-node", "lab01") and bool(self.data.get("nodes"))
        can_add = self.path is not None and kind == "multi-node"
        self.export_clash_btn.configure(state="normal" if can_export else "disabled")
        self.add_node_btn.configure(state="normal" if can_add else "disabled")

    def export_clash(self) -> Path:
        if self.path is None:
            raise RuntimeError("请先打开本地工作区。")
        kind = self.data.get("workspace_kind")
        if kind == "multi-node":
            from .nodes import export_clash_to_workspace

            target = export_clash_to_workspace(self.path)
        elif kind == "lab01":
            import os
            import tempfile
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
                content = render_clash_profile(spec, client_key)
            finally:
                del client_key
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
        messagebox.showinfo("导出成功", f"已导出独立 Clash Meta 配置文件：\n{target}", parent=self.root)

    def _open_add_node_dialog(self) -> None:
        if self.path is None or self.data.get("workspace_kind") != "multi-node":
            return
        from .adapters.ssh_runner import SshRunnerError, fetch_host_key, parse_ed25519_host_key
        from .nodes import NodeError, onboard_node

        dialog = tk.Toplevel(self.root)
        dialog.title("新增 VPS 节点（通用 Linux）")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.configure(background=PAPER)
        dialog.resizable(False, False)

        fields = {
            "node_id": tk.StringVar(master=dialog, value=""),
            "endpoint": tk.StringVar(master=dialog, value=""),
            "ssh_user": tk.StringVar(master=dialog, value="root"),
            "ssh_port": tk.StringVar(master=dialog, value="22"),
            "provider": tk.StringVar(master=dialog, value="manual"),
            "region": tk.StringVar(master=dialog, value=""),
            "source_cidr": tk.StringVar(master=dialog, value="0.0.0.0/0"),
            "host_key": tk.StringVar(master=dialog, value=""),
        }
        egress_var = tk.BooleanVar(master=dialog, value=True)
        status_var = tk.StringVar(master=dialog, value="填写公网 IP 后可点击「抓取指纹」自动读取 Ed25519 主机公钥。")

        form = tk.Frame(dialog, bg=PAPER, padx=18, pady=14)
        form.pack(fill="both", expand=True)

        rows = (
            ("节点名称 (node_id)", "node_id"),
            ("公网 IPv4", "endpoint"),
            ("SSH 用户名", "ssh_user"),
            ("SSH 端口", "ssh_port"),
            ("云厂商 (如 vultr / manual)", "provider"),
            ("地区备注 (如 Tokyo)", "region"),
            ("UDP 来源白名单 (0.0.0.0/0 或 /32)", "source_cidr"),
        )
        for idx, (label, key) in enumerate(rows):
            self._text(form, label, bg=PAPER, font=self.small, fg=MUTED).grid(row=idx, column=0, sticky="w", pady=4, padx=(0, 12))
            ttk.Entry(form, textvariable=fields[key], width=42).grid(row=idx, column=1, columnspan=2, sticky="ew", pady=4)

        hk_row = len(rows)
        self._text(form, "SSH 主机公钥 (ssh-ed25519)", bg=PAPER, font=self.small, fg=MUTED).grid(
            row=hk_row, column=0, sticky="w", pady=4, padx=(0, 12),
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
            row=hk_row, column=2, sticky="e", padx=(6, 0), pady=4,
        )
        tk.Checkbutton(
            form,
            text="开启 IPv4 公网出口转发与 SNAT（默认开启，自动隔离内网与 Metadata）",
            variable=egress_var,
            bg=PAPER,
            fg=INK,
            activebackground=PAPER,
            font=self.normal,
        ).grid(row=hk_row + 1, column=0, columnspan=3, sticky="w", pady=(8, 4))

        self._text(form, variable=status_var, bg=PAPER, fg=MUTED, font=self.small, wraplength=440).grid(
            row=hk_row + 2, column=0, columnspan=3, sticky="w", pady=(4, 10),
        )

        def on_save() -> None:
            try:
                port = int(fields["ssh_port"].get().strip() or "22")
                spec = onboard_node(
                    self.path,
                    node_id=fields["node_id"].get().strip(),
                    endpoint=fields["endpoint"].get().strip(),
                    ssh_user=fields["ssh_user"].get().strip() or "root",
                    ssh_port=port,
                    provider=fields["provider"].get().strip() or "manual",
                    region=fields["region"].get().strip(),
                    source_cidr=fields["source_cidr"].get().strip() or "0.0.0.0/0",
                    ipv4_egress=bool(egress_var.get()),
                    host_key=fields["host_key"].get().strip() or None,
                    do_fetch_host_key=False,
                )
                fp = parse_ed25519_host_key(spec["host_key"])["fingerprint"]
            except (ValueError, NodeError, SshRunnerError) as exc:
                status_var.set(f"保存失败：{exc}")
                return
            dialog.destroy()
            self.refresh()
            self.notice.set(f"已登记节点 {spec['node_id']}（子网 {spec['server_address']}，主机指纹 {fp}）。")

        buttons = tk.Frame(form, bg=PAPER)
        buttons.grid(row=hk_row + 3, column=0, columnspan=3, sticky="e")
        ttk.Button(buttons, text="取消", style="Pvm.TButton", command=dialog.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(buttons, text="保存并登记", style="Pvm.TButton", command=on_save).pack(side="right")

    def _heading(self, title, note) -> None:
        self._text(self.content, title, font=self.heading).pack(fill="x")
        self._text(self.content, note, fg=MUTED).pack(fill="x", pady=(1, 15))

    def show(self, page: str) -> None:
        if page not in VIEWS:
            return
        self.current = page
        for child in self.content.winfo_children():
            child.destroy()
        self.tables.clear()
        for key, button in self._nav.items():
            color = NAV_ACTIVE if key == page else NAVY
            button.configure(bg=color, highlightbackground=color)
        self._heading(*VIEWS[page])
        {"workspace": self._workspace_page, "nodes": self._nodes_page, "plans": self._plans_page}[page]()

    def _card(self, parent):
        return tk.Frame(parent, bg=PAPER, highlightbackground=LINE, highlightthickness=1)

    def _stats(self) -> None:
        row = tk.Frame(self.content, bg=CANVAS)
        row.pack(fill="x", pady=(0, 12))
        for index, (title, value) in enumerate((
            ("节点", len(self.data["nodes"])), ("已保存计划", len(self.data["plans"])),
            ("执行任务", len(self.data["jobs"])),
        )):
            row.grid_columnconfigure(index, weight=1, uniform="stats")
            card = self._card(row)
            card.grid(row=0, column=index, sticky="ew", padx=(0, 10 if index < 2 else 0))
            self._text(card, title, bg=PAPER, fg=MUTED).pack(fill="x", padx=15, pady=(8, 0))
            self._text(card, str(value), font=self.number, bg=PAPER).pack(fill="x", padx=15, pady=(0, 8))

    def _workspace_page(self) -> None:
        self._stats()
        card = self._card(self.content)
        card.pack(fill="x", pady=(0, 13))
        access = self.data.get("access")
        qualification = ACCESS_LABELS.get(access, "写入资格未知")
        color = GREEN if access == "eligible" else ORANGE if access == "blocked" else MUTED
        self._text(card, qualification, font=self.strong, bg=PAPER, fg=color).pack(
            side="right", padx=14, pady=12)
        epoch = self.data.get("epoch") or "—"
        self._text(card, f"登记设备  {self.data.get('device') or '—'}    ·    代际  {epoch}",
                   font=self.strong, bg=PAPER).pack(side="left", padx=14, pady=12)

        self._text(self.content, "执行任务", font=self.section).pack(fill="x", pady=(0, 6))
        columns = (("resource", "对象", 150), ("state", "结果", 115), ("time", "更新时间", 145),
                   ("reason", "结果说明", 200), ("id", "任务 ID", 180))
        rows = []
        for job in self.data["jobs"]:
            rows.append((
                job.get("resource", "—"), label_for(job.get("state")),
                time_label(job.get("updated_at") or job.get("started_at")),
                result_label(job.get("reason")), job.get("id", "—"),
            ))
        self._table(self.content, "jobs", columns, rows, empty="暂无执行任务。")

    def _nodes_page(self) -> None:
        columns = (("resource", "节点", 155), ("provider", "供应商", 125), ("region", "地区", 92),
                   ("status", "已存状态", 125), ("endpoint", "Endpoint", 215), ("revision", "修订", 80))
        rows = [
            (item["resource"], item.get("provider") or "—", item.get("region") or "—",
             label_for(item.get("status")), item.get("endpoint") or "—",
             item["revision"] if item.get("revision") is not None else "—")
            for item in self.data["nodes"]
        ]
        self._table(self.content, "nodes", columns, rows, empty="此工作区暂无节点记录。")
        self._text(self.content, "状态来自本地记录。", font=self.small, fg=MUTED).pack(
            fill="x", before=self.tables["nodes"].master, pady=(0, 8))

    def _plans_page(self) -> None:
        self._plans_by_row.clear()
        columns = (("node", "对象", 150), ("risk", "风险", 75), ("result", "结果", 115),
                   ("time", "已保存", 160), ("id", "计划 ID", 200))
        plans = self.data["plans"]
        rows = [
            (plan.get("resource", "—"), RISK_LABELS.get(plan.get("risk"), "—"),
             label_for((plan.get("result") or {}).get("state", "planned")),
             time_label(plan.get("created_at")), plan.get("id", "—"))
            for plan in plans
        ]
        tree = self._table(self.content, "plans", columns, rows, empty="此工作区暂无已保存的计划。", height=5)
        for row, plan in zip(tree.get_children(), plans, strict=True):
            self._plans_by_row[row] = plan
        detail = self._card(self.content)
        detail.pack(fill="both", expand=True, pady=(10, 0))
        self._text(detail, "计划详情", bg=PAPER, font=self.section).pack(fill="x", padx=13, pady=(5, 2))
        scrollbar = ttk.Scrollbar(detail)
        scrollbar.pack(side="right", fill="y", padx=(0, 4), pady=(0, 6))
        self.plan_detail = tk.Text(detail, wrap="word", font=self.normal, bg=PAPER, fg=INK, relief="flat",
                                   borderwidth=0, padx=13, pady=5, yscrollcommand=scrollbar.set,
                                   highlightthickness=1, highlightbackground=PAPER, highlightcolor=FOCUS,
                                   height=6, takefocus=True)
        self.plan_detail.pack(side="left", fill="both", expand=True)
        scrollbar.configure(command=self.plan_detail.yview)
        tree.bind("<<TreeviewSelect>>", self._display_plan)
        selected = next(
            (row for row, plan in self._plans_by_row.items() if plan.get("id") == self._selected_plan), None,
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

    def _table(self, parent, key, columns, rows, *, empty, height=8):
        card = self._card(parent)
        card.pack(fill="both", expand=True)
        if not rows:
            self._text(card, empty, bg=PAPER, fg=MUTED).pack(fill="x", padx=14, pady=9)
        names = [column[0] for column in columns]
        tree = ttk.Treeview(card, columns=names, show="headings", style="Pvm.Treeview",
                            selectmode="browse", height=height)
        scroll = ttk.Scrollbar(card, orient="vertical", command=tree.yview)
        horizontal = ttk.Scrollbar(card, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=scroll.set, xscrollcommand=horizontal.set)
        horizontal.pack(side="bottom", fill="x")
        scroll.pack(side="right", fill="y")
        tree.pack(side="left", fill="both", expand=True)
        for name, caption, width in columns:
            tree.heading(name, text=caption, anchor="w")
            tree.column(name, minwidth=max(60, width // 2), width=width, anchor="w")
        tree.tag_configure("stripe", background="#f6f8fc")
        for index, row in enumerate(rows):
            tree.insert("", "end", values=row, tags=("stripe",) if index % 2 else ())
        self.tables[key] = tree
        return tree


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Open the Personal VPN Manager read-only desktop prototype.")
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
