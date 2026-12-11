import base64
import hashlib
import ipaddress
import os
from pathlib import Path
import queue
import socket
import threading
import time
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

import paramiko
import storage
import npu
import actions
import exclusive
from overview import summarize


def fingerprint(key):
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


class Monitor:
    def __init__(self, root):
        self.root = root
        root.title("Ascend 机器监控 v0.10.0")
        root.minsize(960, 620)
        root.configure(bg="#f3f6fa")
        self.center_window(root, 1280, 840)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure(".", font=("Microsoft YaHei UI", 10))
        style.configure("TFrame", background="#f3f6fa")
        style.configure("TLabel", background="#f3f6fa", foreground="#24354b")
        style.configure("TLabelframe", background="#f3f6fa", bordercolor="#cfdbe8")
        style.configure("TLabelframe.Label", background="#f3f6fa", foreground="#1f3b5c", font=("Microsoft YaHei UI", 10, "bold"))
        style.configure("TCheckbutton", background="#f3f6fa", foreground="#24354b")
        style.map("TCheckbutton", background=[("active", "#f3f6fa")])
        style.configure("TRadiobutton", background="#f3f6fa", foreground="#24354b")
        style.map("TRadiobutton", background=[("active", "#f3f6fa")])
        style.configure("TMenubutton", padding=(12, 8), background="#ffffff", borderwidth=1)
        style.configure("Title.TLabel", font=("Microsoft YaHei UI", 20, "bold"))
        style.configure("Summary.TLabel", foreground="#526b85")
        style.configure("TButton", padding=(14, 8), background="#ffffff", borderwidth=1)
        style.configure("Primary.TButton", background="#2463ba", foreground="white")
        style.map("Primary.TButton", background=[("active", "#174b94")])
        style.configure("Treeview", rowheight=34, background="white", fieldbackground="white", borderwidth=0)
        style.configure("Treeview.Heading", padding=9, background="#e8eef6", foreground="#52667f", relief="flat")
        style.map("Treeview", background=[("selected", "#dbeafe")], foreground=[("selected", "#153f75")])
        style.configure("TNotebook", background="#f3f6fa", borderwidth=0)
        style.configure("TNotebook.Tab", padding=(18, 8), background="#e8eef6")
        style.map("TNotebook.Tab", background=[("selected", "#ffffff")])
        frame = ttk.Frame(root, padding=20)
        frame.pack(fill="both", expand=True)
        header = ttk.Frame(frame)
        header.pack(fill="x")
        ttk.Label(header, text="Ascend 机器监控", style="Title.TLabel").pack(side="left")
        ttk.Button(header, text="＋ 添加机器", style="Primary.TButton", command=self.new_machine).pack(side="right")
        self.summary = ttk.Label(frame, text="添加机器开始监控", style="Summary.TLabel")
        self.summary.pack(anchor="w", pady=(8, 18))
        toolbar = ttk.Frame(frame)
        toolbar.pack(fill="x", pady=(0, 10))
        self.selected_label = ttk.Label(toolbar, text="选择机器查看详情")
        self.selected_label.pack(side="left")
        self.single_buttons = []
        for title, callback in [("编辑连接", self.edit), ("连接诊断", self.details)]:
            button = ttk.Button(toolbar, text=title, command=callback, state="disabled")
            button.pack(side="right", padx=(6, 0))
            self.single_buttons.append(button)
        self.operation_menu = ttk.Menubutton(toolbar, text="对选中机器操作", state="disabled")
        menu = tk.Menu(self.operation_menu, tearoff=False)
        menu.add_command(label="重新连接", command=self.reconnect_selected)
        menu.add_separator()
        menu.add_command(label="一键独占锁定…", command=self.exclusive_lock_dialog)
        menu.add_command(label="一键恢复解锁…", command=self.exclusive_restore_dialog, state="disabled")
        menu.add_command(label="查看独占凭据与状态…", command=self.exclusive_info_dialog)
        menu.add_separator()
        menu.add_command(label="发送 wall 通知…", command=lambda: self.batch_dialog("wall"))
        menu.add_command(label="释放 host 页缓存…", command=lambda: self.batch_dialog("cache"))
        menu.add_separator()
        menu.add_command(label="结束 NPU 占用进程…", command=lambda: self.batch_dialog("kill"))
        menu.add_separator()
        menu.add_command(label="移除机器…", command=self.confirm_remove)
        self.operation_popup = menu
        self.operation_menu.configure(menu=menu)
        self.operation_menu.pack(side="right", padx=6)
        self.action_busy = False
        ttk.Label(
            frame,
            text="自动刷新 · 10 秒  ｜  双芯片按芯片统计  ｜  Ctrl / Shift 多选，Ctrl+A 全选，右键快捷操作  ｜  拖动中间分隔线调整高度",
            style="Summary.TLabel",
            anchor="w",
        ).pack(side="bottom", fill="x", pady=(10, 0))
        panes = ttk.Panedwindow(frame, orient="vertical")
        panes.pack(fill="both", expand=True)
        fleet = ttk.Frame(panes)
        detail = ttk.Frame(panes, padding=(0, 14, 0, 0))
        panes.add(fleet, weight=1)
        panes.add(detail, weight=1)
        self.table = self.make_table(fleet,
            ("地址", "连接状态", "独占状态", "占用状态", "占用 NPU", "负载未归属", "平均利用率", "显存 GiB", "进程数", "最近检测"),
            (170, 90, 80, 130, 85, 85, 85, 140, 55, 95), 5, expand=True)
        self.table.heading("占用 NPU", text="占用 / 总单元")
        self.table.configure(selectmode="extended")
        self.table.bind("<<TreeviewSelect>>", self.render)
        self.table.bind("<Double-1>", self.open_details)
        self.table.bind("<Control-a>", self.select_all)
        self.table.bind("<Button-3>", self.open_context_menu)
        self.selection_title = ttk.Label(detail, text="选择机器查看资源", font=("Microsoft YaHei UI", 12, "bold"))
        self.selection_title.pack(anchor="w")
        self.resource_status = ttk.Label(detail, text="", wraplength=1100, style="Summary.TLabel")
        self.resource_status.pack(anchor="w", pady=(4, 10))
        self.detail_tabs = ttk.Notebook(detail)
        self.detail_tabs.pack(fill="both", expand=True)
        devices = ttk.Frame(self.detail_tabs)
        processes = ttk.Frame(self.detail_tabs)
        raw = ttk.Frame(self.detail_tabs)
        for page, title in [(devices, "NPU 设备"), (processes, "占用进程与目录"), (raw, "原始输出")]:
            self.detail_tabs.add(page, text=title)
        self.device_table = self.make_table(devices,
            ("NPU", "型号", "状态", "健康", "利用率 %", "显存 MB", "温度 °C", "功耗 W"),
            (65, 130, 175, 65, 85, 150, 80, 90), 5, expand=True)
        self.process_details = tk.Text(processes, height=3, wrap="word",
            font=("Microsoft YaHei UI", 10), bg="#eef4fc", fg="#263449", relief="flat", padx=12, pady=8)
        self.process_details.pack(side="bottom", fill="x", pady=(8, 0))
        self.process_details.configure(state="disabled")
        self.process_table = self.make_table(processes,
            ("NPU", "PID", "进程名", "显存 MB", "工作目录"), (65, 90, 170, 100, 480), 4, expand=True)
        self.process_table.bind("<<TreeviewSelect>>", self.show_process)
        self.raw_text = tk.Text(raw, wrap="none", font=("Consolas", 10), bg="#142338", fg="#d8e8fa", height=8)
        raw_scroll = ttk.Scrollbar(raw, orient="horizontal", command=self.raw_text.xview)
        raw_scroll.pack(side="bottom", fill="x")
        self.raw_text.pack(fill="both", expand=True)
        self.raw_text.configure(xscrollcommand=raw_scroll.set, state="disabled")
        self.entry_window = tk.Toplevel(root)
        self.entry_window.withdraw()
        self.entry_window.title("机器连接")
        self.entry_window.configure(bg="#f3f6fa")
        self.entry_window.resizable(False, False)
        self.entry_window.transient(root)
        self.entry_window.protocol("WM_DELETE_WINDOW", self.entry_window.withdraw)
        self.entry_window.bind("<Escape>", lambda _e: self.entry_window.withdraw())
        form = ttk.Frame(self.entry_window, padding=24)
        form.pack(fill="both", expand=True)
        form.columnconfigure(1, weight=1)
        self.fields = []
        for i, (label, value) in enumerate([("机器 IP", ""), ("SSH 端口", "22"), ("用户名", "root"), ("密码", "")]):
            ttk.Label(form, text=label).grid(row=i, column=0, sticky="w", padx=(0, 14), pady=10)
            entry = ttk.Entry(form, width=26, show="*" if i == 3 else "")
            entry.insert(0, value)
            entry.bind("<Return>", lambda _e: self.add())
            entry.grid(row=i, column=1, sticky="ew", pady=10)
            self.fields.append(entry)
        btn_row = ttk.Frame(form)
        btn_row.grid(row=4, column=0, columnspan=2, sticky="ew", pady=(14, 10))
        ttk.Button(btn_row, text="取消", command=self.entry_window.withdraw).pack(side="left")
        ttk.Button(btn_row, text="保存并连接", style="Primary.TButton", command=self.add).pack(side="right")
        ttk.Label(form, text="密码使用当前 Windows 账户加密保存", style="Summary.TLabel").grid(row=5, columnspan=2, pady=(2, 0))
        self.targets = {}
        self.events = queue.Queue()
        self.sequence = 0
        self.editing = None
        try:
            for row in storage.load():
                self.insert(row)
        except Exception as exc:
            messagebox.showerror("读取保存信息失败", f"无法恢复机器信息，请检查配置文件或 Windows 账户。\n{exc}")
        root.after(100, self.tick)

    def center_window(self, window, width, height, parent=None, fit_content=False):
        window.update_idletasks()
        screen_w = max(window.winfo_screenwidth(), 800)
        screen_h = max(window.winfo_screenheight(), 600)
        if fit_content:
            width = max(width, window.winfo_reqwidth() + 16)
            height = max(height, window.winfo_reqheight() + 16)
        w = min(width, max(screen_w - 48, 400))
        h = min(height, max(screen_h - 80, 340))
        if parent is not None and parent.winfo_viewable() and parent.winfo_width() > 1 and parent.winfo_height() > 1:
            x = parent.winfo_rootx() + (parent.winfo_width() - w) // 2
            y = parent.winfo_rooty() + (parent.winfo_height() - h) // 2
        else:
            x = (screen_w - w) // 2
            y = (screen_h - h) // 2
        x = max(16, min(x, screen_w - w - 16))
        y = max(16, min(y, screen_h - h - 48))
        window.geometry(f"{w}x{h}+{x}+{y}")

    def make_dialog(self, title, width, height, min_w=None, min_h=None):
        dialog = tk.Toplevel(self.root)
        dialog.withdraw()
        dialog.title(title)
        dialog.configure(bg="#f3f6fa")
        if min_w and min_h:
            dialog.minsize(min_w, min_h)
        dialog.transient(self.root)
        return dialog

    def show_dialog(self, dialog, width, height, modal=True):
        self.center_window(dialog, width, height, parent=self.root, fit_content=True)
        dialog.deiconify()
        dialog.lift()
        dialog.focus_force()
        if modal and self.root.winfo_viewable():
            try:
                dialog.grab_set()
            except tk.TclError:
                pass

    def make_scrolled_text(self, parent, height=5, **kwargs):
        wrap_frame = ttk.Frame(parent)
        text = tk.Text(wrap_frame, height=height, **kwargs)
        scroll = ttk.Scrollbar(wrap_frame, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        text.pack(side="left", fill="both", expand=True)
        return wrap_frame, text

    def open_context_menu(self, event):
        row_id = self.table.identify_row(event.y)
        if not row_id:
            return
        if row_id not in self.table.selection():
            self.table.selection_set(row_id)
            self.table.focus(row_id)
            self.render()
        try:
            self.operation_popup.tk_popup(event.x_root, event.y_root)
        finally:
            self.operation_popup.grab_release()

    def select_all(self, event=None):
        self.table.selection_set(self.table.get_children())
        return "break"

    def reconnect_selected(self):
        selected = self.table.selection()
        if not selected:
            messagebox.showinfo("选择机器", "请先选择一台或多台机器。")
            return
        triggered = False
        for ident in selected:
            row = self.targets.get(ident)
            if row is None or row.get("exclusive_busy") or row.get("in_flight"):
                continue
            row["paused"] = False
            row["single_retry"] = True
            row["due"] = 0
            row["connection_status"] = "正在重新连接（单次）"
            self.table.set(ident, "连接状态", "正在重连")
            triggered = True
        if triggered:
            self.persist()
            self.refresh_overview()
            self.render()

    def confirm_remove(self):
        selected = self.table.selection()
        count = len(selected)
        if not count:
            return
        locked = sum(bool(self.targets[ident].get("exclusive")) for ident in selected)
        prompt = f"移除选中的 {count} 台机器及本地保存的连接信息？"
        if locked:
            prompt = (
                f"选中的机器中有 {locked} 台正处于独占锁定或待恢复状态！\n"
                "移除会删除本地保存的原始密码与密钥备份（服务器远端备份目录仍保留），"
                "建议先执行「一键恢复解锁」。\n\n确定仍要移除吗？"
            )
        if messagebox.askyesno("移除机器", prompt):
            self.remove()

    def exclusive_label(self, row):
        info = row.get("exclusive")
        if not info:
            return "未锁定"
        if info.get("state") == "locked":
            return "已独占"
        return "待恢复"

    def _copy_to_clipboard(self, text, parent=None, button=None, original_label=None):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.root.update_idletasks()
        if button is not None:
            label = original_label or button.cget("text")
            button.configure(text="已复制 ✓")
            owner = parent or self.root
            owner.after(1600, lambda: button.winfo_exists() and button.configure(text=label))
        else:
            messagebox.showinfo("已复制", "已复制到剪贴板。", parent=parent or self.root)

    def _open_directory(self, path, parent=None):
        folder = Path(path)
        folder.mkdir(parents=True, exist_ok=True)
        try:
            if os.name == "nt":
                os.startfile(str(folder))
            else:
                messagebox.showinfo("密钥目录", str(folder), parent=parent or self.root)
        except Exception as exc:
            messagebox.showerror("无法打开目录", f"{folder}\n{exc}", parent=parent or self.root)

    def _format_ssh_command(self, target, key_path=None):
        ip, port, user = target
        parts = ["ssh"]
        if key_path:
            parts.extend(["-i", f'"{key_path}"'])
        if port != 22:
            parts.extend(["-p", str(port)])
        parts.append(f"{user}@{ip}")
        return " ".join(parts)

    def exclusive_lock_dialog(self):
        selected = self.table.selection()
        if not selected:
            messagebox.showinfo("选择机器", "请先选择一台或多台机器。")
            return
        if self.action_busy:
            messagebox.showinfo("操作进行中", "请等待当前批量操作结束。")
            return

        dialog = self.make_dialog("一键独占锁定", 780, 650, min_w=700, min_h=560)
        container = ttk.Frame(dialog, padding=16)
        container.pack(fill="both", expand=True)

        header = ttk.Frame(container)
        header.pack(fill="x", pady=(0, 6))
        ttk.Label(header, text=f"目标机器 · {len(selected)} 台", font=("Microsoft YaHei UI", 12, "bold")).pack(side="left")
        ttk.Label(header, text="先备份原密码与公钥到本地及远端，再生效锁定", style="Summary.TLabel").pack(side="right")

        targets_wrap, targets_box = self.make_scrolled_text(
            container, height=3, wrap="word", relief="flat", bg="#eef4fc", fg="#24354b",
            font=("Microsoft YaHei UI", 9), padx=10, pady=6
        )
        targets_wrap.pack(fill="x", pady=(0, 10))
        eligible = []
        for ident in selected:
            row = self.targets[ident]
            address = f"{row['target'][0]}:{row['target'][1]}  用户 {row['target'][2]}"
            if row.get("exclusive"):
                targets_box.insert("end", f"{address}  [{self.exclusive_label(row)}，将跳过以防覆盖原始备份]\n")
            elif not row.get("key"):
                targets_box.insert("end", f"{address}  [未确认主机指纹，将跳过]\n")
            else:
                eligible.append(ident)
                targets_box.insert("end", f"{address}  [待独占锁定]\n")
        targets_box.configure(state="disabled")

        pw_frame = ttk.LabelFrame(container, text="1. 统一临时密码（可直接输入自定义密码或随机生成）", padding=10)
        pw_frame.pack(fill="x", pady=(0, 10))
        pw_var = tk.StringVar(value=exclusive.generate_temp_password())
        pw_entry = ttk.Entry(pw_frame, textvariable=pw_var, width=32, show="*")
        pw_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        show_pw = tk.BooleanVar(value=False)

        def toggle_pw():
            pw_entry.configure(show="" if show_pw.get() else "*")

        ttk.Checkbutton(pw_frame, text="显示", variable=show_pw, command=toggle_pw).pack(side="left", padx=(0, 8))
        ttk.Button(pw_frame, text="随机生成", command=lambda: pw_var.set(exclusive.generate_temp_password())).pack(side="left", padx=(0, 6))
        copy_pw_btn = ttk.Button(pw_frame, text="复制密码")
        copy_pw_btn.configure(command=lambda: self._copy_to_clipboard(pw_var.get(), parent=dialog, button=copy_pw_btn, original_label="复制密码"))
        copy_pw_btn.pack(side="left")

        key_frame = ttk.LabelFrame(container, text="2. SSH 公钥策略（原 authorized_keys 将备份并迁移到远端备份目录）", padding=10)
        key_frame.pack(fill="x", pady=(0, 10))
        detected_path, detected_pubkey = exclusive.detect_default_local_pubkey()
        key_mode = tk.StringVar(value="custom" if detected_pubkey else "temp")

        mode_row = ttk.Frame(key_frame)
        mode_row.pack(fill="x", pady=(0, 6))
        ttk.Radiobutton(mode_row, text="仅保留我指定的公钥", variable=key_mode, value="custom").pack(side="left", padx=(0, 18))
        ttk.Radiobutton(mode_row, text="本地自动生成临时 Ed25519 密钥对", variable=key_mode, value="temp").pack(side="left")

        key_body = ttk.Frame(key_frame)
        key_body.pack(fill="x")

        temp_panel = ttk.Frame(key_body)
        ttk.Label(temp_panel, text=f"确认后自动生成临时密钥对，私钥保存至：{exclusive.default_keys_dir()}", style="Summary.TLabel").pack(side="left")
        ttk.Button(temp_panel, text="打开目录", command=lambda: self._open_directory(exclusive.default_keys_dir(), parent=dialog)).pack(side="right")

        custom_panel = ttk.Frame(key_body)
        custom_header = ttk.Frame(custom_panel)
        custom_header.pack(fill="x")
        pubkey_hint = f"已自动载入本机公钥：{detected_path}" if detected_path else "可粘贴一条或多条 OpenSSH 公钥（ssh-ed25519 / ssh-rsa 等）"
        pubkey_hint_label = ttk.Label(custom_header, text=pubkey_hint, style="Summary.TLabel")
        pubkey_hint_label.pack(side="left")

        pubkey_wrap, pubkey_text = self.make_scrolled_text(custom_panel, height=3, wrap="word", font=("Consolas", 9))

        def load_pubkey_file():
            chosen = filedialog.askopenfilename(
                parent=dialog,
                title="选择 SSH 公钥文件",
                initialdir=str(Path.home() / ".ssh") if (Path.home() / ".ssh").exists() else str(Path.home()),
                filetypes=[("SSH 公钥 (*.pub)", "*.pub"), ("所有文件", "*.*")],
            )
            if not chosen:
                return
            try:
                content = Path(chosen).read_text(encoding="utf-8").strip()
                exclusive.validate_public_keys(content)
            except Exception as exc:
                messagebox.showerror("公钥文件无效", str(exc), parent=dialog)
                return
            key_mode.set("custom")
            pubkey_text.delete("1.0", tk.END)
            pubkey_text.insert("1.0", content)
            pubkey_hint_label.configure(text=f"已载入：{chosen}")
            sync_key_mode()

        ttk.Button(custom_header, text="导入 .pub 文件…", command=load_pubkey_file).pack(side="right")
        pubkey_wrap.pack(fill="x", pady=(4, 0))
        if detected_pubkey:
            pubkey_text.insert("1.0", detected_pubkey)

        def sync_key_mode(*_args):
            if key_mode.get() == "custom":
                temp_panel.pack_forget()
                custom_panel.pack(fill="x")
            else:
                custom_panel.pack_forget()
                temp_panel.pack(fill="x", pady=(2, 0))

        key_mode.trace_add("write", sync_key_mode)
        sync_key_mode()

        opt_frame = ttk.LabelFrame(container, text="3. 远端备份路径与踢出策略", padding=10)
        opt_frame.pack(fill="x", pady=(0, 10))
        backup_row = ttk.Frame(opt_frame)
        backup_row.pack(fill="x", pady=(0, 6))
        ttk.Label(backup_row, text="远端备份目录：").pack(side="left")
        backup_dir_var = tk.StringVar(value=exclusive.DEFAULT_BACKUP_DIR)
        ttk.Entry(backup_row, textvariable=backup_dir_var, width=42).pack(side="left", fill="x", expand=True, padx=(6, 0))

        kick_var = tk.BooleanVar(value=True)
        keep_ip_var = tk.BooleanVar(value=False)
        keep_ip_check = ttk.Checkbutton(opt_frame, text="保留来自本机同一源 IP 的已有 SSH 连接（如当前已打开的 Xshell / VS Code）", variable=keep_ip_var)

        def sync_kick():
            keep_ip_check.configure(state="normal" if kick_var.get() else "disabled")
            if not kick_var.get():
                keep_ip_var.set(False)

        ttk.Checkbutton(opt_frame, text="踢掉其他所有 SSH 连接（自动保护 sshd 主进程与本程序当前通道）", variable=kick_var, command=sync_kick).pack(anchor="w")
        keep_ip_check.pack(anchor="w", padx=(20, 0), pady=(2, 0))

        bottom = ttk.Frame(container)
        bottom.pack(side="bottom", fill="x", pady=(10, 0))
        summary_state = {"text": "", "key_path": None}

        copy_summary_btn = ttk.Button(bottom, text="复制临时连接信息", state="disabled")
        copy_summary_btn.configure(
            command=lambda: self._copy_to_clipboard(summary_state["text"], parent=dialog, button=copy_summary_btn, original_label="复制临时连接信息")
        )
        copy_summary_btn.pack(side="left")

        close_btn = ttk.Button(bottom, text="取消", command=dialog.destroy)
        close_btn.pack(side="right", padx=(8, 0))

        result_wrap, result = self.make_scrolled_text(
            container, height=5, wrap="word", state="disabled", font=("Microsoft YaHei UI", 9),
            bg="#ffffff", fg="#24354b", relief="solid", borderwidth=1, padx=8, pady=6
        )
        result_wrap.pack(fill="both", expand=True)

        def on_escape(_event=None):
            if not self.action_busy:
                dialog.destroy()

        dialog.bind("<Escape>", on_escape)

        pending = queue.Queue()

        def append_log(line):
            result.configure(state="normal")
            result.insert("end", line + "\n")
            result.see("end")
            result.configure(state="disabled")

        def worker(jobs, temp_password, public_keys, backup_dir, kick_others, keep_same_ip, selected_mode, saved_key_path):
            job_idents = [ident for ident, _ in jobs]
            succeeded_targets = []
            for ident, row_snapshot in jobs:
                address = f"{row_snapshot['target'][0]}:{row_snapshot['target'][1]}"
                try:
                    def stage_hook(record, machine_id=ident):
                        done_event = threading.Event()
                        pending.put(("stage_backup", machine_id, record, done_event))
                        if not done_event.wait(timeout=15):
                            raise RuntimeError("本地保存加密备份超时，已中止远程变更")

                    outcome = exclusive.lock_machine(
                        row_snapshot,
                        temp_password=temp_password,
                        public_keys=public_keys,
                        backup_dir=backup_dir,
                        kick_others=kick_others,
                        keep_same_ip=keep_same_ip,
                        key_mode=selected_mode,
                        temp_key_path=saved_key_path,
                        on_output=lambda msg, host=address: pending.put(("log", f"{host}  {msg}")),
                        on_backup_ready=stage_hook,
                    )
                    done_event = threading.Event()
                    pending.put(("locked", ident, temp_password, outcome["backup"], done_event))
                    done_event.wait(timeout=15)
                    succeeded_targets.append(row_snapshot["target"])
                except Exception as exc:
                    pending.put(("log", f"{address}  独占锁定失败：{exc}"))
            pending.put(("done", job_idents, succeeded_targets, temp_password, saved_key_path))

        def poll():
            while not pending.empty():
                item = pending.get_nowait()
                kind = item[0]
                if kind == "log":
                    append_log(item[1])
                elif kind == "stage_backup":
                    _, ident, record, done_event = item
                    row = self.targets.get(ident)
                    if row is not None:
                        row["exclusive"] = record
                        self.persist()
                        self.refresh_overview()
                    done_event.set()
                elif kind == "locked":
                    _, ident, new_password, record, done_event = item
                    row = self.targets.get(ident)
                    if row is not None:
                        row["password"] = new_password
                        row["exclusive"] = record
                        row["failures"] = 0
                        row["paused"] = False
                        row["proc_password_failed"] = False
                        row["proc_password_blocked"].clear()
                        row["due"] = 0
                        self.persist()
                        self.refresh_overview()
                        self.render()
                    done_event.set()
                elif kind == "done":
                    _, job_idents, succeeded_targets, used_pw, used_key_path = item
                    for ident in job_idents:
                        row = self.targets.get(ident)
                        if row is not None:
                            row["exclusive_busy"] = False
                            row["due"] = 0
                    self.action_busy = False
                    dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
                    close_btn.configure(text="完成并关闭", state="normal")
                    if succeeded_targets:
                        lines = [f"统一临时密码：{used_pw}"]
                        if used_key_path:
                            lines.append(f"本地临时私钥：{used_key_path}")
                        lines.append("SSH 登录命令：")
                        for target in succeeded_targets:
                            lines.append("  " + self._format_ssh_command(target, used_key_path))
                        summary_state["text"] = "\n".join(lines)
                        summary_state["key_path"] = used_key_path
                        copy_summary_btn.configure(state="normal")
                        append_log(f"完成：成功锁定 {len(succeeded_targets)} / {len(job_idents)} 台机器。")
                        if used_key_path:
                            append_log(f"临时私钥已保存至：{used_key_path}")
                    else:
                        append_log("未成功锁定任何机器，请检查上方错误信息。")
                    self.render()
                    return
            dialog.after(150, poll)

        def submit():
            if not eligible:
                messagebox.showinfo("无可锁定机器", "选中的机器均已锁定或尚未确认主机指纹。", parent=dialog)
                return
            try:
                temp_password = exclusive.validate_temp_password(pw_var.get())
                clean_backup = exclusive.validate_backup_dir(backup_dir_var.get())
                selected_mode = key_mode.get()
                public_keys = None
                if selected_mode == "custom":
                    public_keys = exclusive.validate_public_keys(pubkey_text.get("1.0", "end-1c"))
            except Exception as exc:
                messagebox.showerror("参数校验失败", str(exc), parent=dialog)
                return

            if not messagebox.askyesno(
                "确认一键独占锁定",
                f"即将对 {len(eligible)} 台机器执行：\n"
                f"1. 备份原公钥至 {clean_backup}/<用户> 及本地加密配置\n"
                "2. 仅保留本次指定的公钥，并统一更改为临时密码\n"
                + ("3. 踢掉其他 SSH 连接\n" if kick_var.get() else "")
                + "\n确认立即执行吗？",
                parent=dialog,
            ):
                return
            if self.action_busy:
                return
            saved_key_path = None
            if selected_mode != "custom":
                try:
                    private_pem, public_line, fp = exclusive.generate_temp_keypair()
                    saved_key_path = exclusive.save_temp_private_key(private_pem)
                    public_keys = exclusive.validate_public_keys(public_line)
                    append_log(f"已生成本地临时 Ed25519 密钥对（{fp}），私钥已保存至：{saved_key_path}")
                except Exception as exc:
                    messagebox.showerror("生成临时密钥失败", str(exc), parent=dialog)
                    return
            self.action_busy = True
            submit_btn.configure(state="disabled")
            close_btn.configure(state="disabled")
            dialog.protocol("WM_DELETE_WINDOW", lambda: None)
            jobs = []
            for ident in eligible:
                row = self.targets[ident]
                row["exclusive_busy"] = True
                row["generation"] = row.get("generation", 0) + 1
                row["in_flight"] = False
                jobs.append((ident, dict(row)))
            threading.Thread(
                target=worker,
                args=(jobs, temp_password, public_keys, clean_backup, kick_var.get(), keep_ip_var.get(), selected_mode, saved_key_path),
                daemon=True,
            ).start()
            poll()

        submit_btn = ttk.Button(bottom, text="确认一键独占锁定", style="Primary.TButton", command=submit)
        submit_btn.pack(side="right")
        self.show_dialog(dialog, 780, 650)

    def exclusive_restore_dialog(self):
        selected = self.table.selection()
        if not selected:
            messagebox.showinfo("选择机器", "请先选择一台或多台机器。")
            return
        if self.action_busy:
            messagebox.showinfo("操作进行中", "请等待当前批量操作结束。")
            return

        dialog = self.make_dialog("一键恢复解锁", 740, 520, min_w=660, min_h=460)
        container = ttk.Frame(dialog, padding=16)
        container.pack(fill="both", expand=True)

        header = ttk.Frame(container)
        header.pack(fill="x", pady=(0, 6))
        ttk.Label(header, text=f"目标机器 · {len(selected)} 台", font=("Microsoft YaHei UI", 12, "bold")).pack(side="left")
        ttk.Label(header, text="整文件还原原始公钥与原始密码，不残留临时密钥", style="Summary.TLabel").pack(side="right")

        targets_wrap, targets_box = self.make_scrolled_text(
            container, height=5, wrap="word", relief="flat", bg="#eef4fc", fg="#24354b",
            font=("Microsoft YaHei UI", 9), padx=10, pady=6
        )
        targets_wrap.pack(fill="x", pady=(0, 10))
        eligible = []
        for ident in selected:
            row = self.targets[ident]
            address = f"{row['target'][0]}:{row['target'][1]}  用户 {row['target'][2]}"
            info = row.get("exclusive")
            if not info:
                targets_box.insert("end", f"{address}  [未锁定，将跳过]\n")
            else:
                eligible.append(ident)
                targets_box.insert(
                    "end",
                    f"{address}  [{self.exclusive_label(row)} · 锁定于 {info.get('locked_at', '未知')} · 备份目录 {info.get('remote_backup_dir', '')}]\n",
                )
        targets_box.configure(state="disabled")

        cleanup_key_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            container,
            text="若无其他已锁定机器共用，恢复成功后删除对应的本地临时私钥文件",
            variable=cleanup_key_var,
        ).pack(anchor="w", pady=(0, 8))

        bottom = ttk.Frame(container)
        bottom.pack(side="bottom", fill="x", pady=(10, 0))
        close_btn = ttk.Button(bottom, text="取消", command=dialog.destroy)
        close_btn.pack(side="right", padx=(8, 0))

        result_wrap, result = self.make_scrolled_text(
            container, height=8, wrap="word", state="disabled", font=("Microsoft YaHei UI", 9),
            bg="#ffffff", fg="#24354b", relief="solid", borderwidth=1, padx=8, pady=6
        )
        result_wrap.pack(fill="both", expand=True)
        dialog.bind("<Escape>", lambda _e: (not self.action_busy) and dialog.destroy())

        pending = queue.Queue()

        def append_log(line):
            result.configure(state="normal")
            result.insert("end", line + "\n")
            result.see("end")
            result.configure(state="disabled")

        def worker(jobs, delete_temp_keys):
            job_idents = [ident for ident, _ in jobs]
            restored_count = 0
            for ident, row_snapshot in jobs:
                address = f"{row_snapshot['target'][0]}:{row_snapshot['target'][1]}"
                try:
                    outcome = exclusive.restore_machine(
                        row_snapshot,
                        on_output=lambda msg, host=address: pending.put(("log", f"{host}  {msg}")),
                    )
                    done_event = threading.Event()
                    pending.put(("restored", ident, outcome["original_password"], outcome.get("temp_key_path"), delete_temp_keys, done_event))
                    done_event.wait(timeout=15)
                    restored_count += 1
                except Exception as exc:
                    pending.put(("log", f"{address}  恢复解锁失败：{exc}"))
            pending.put(("done", job_idents, restored_count))

        def poll():
            while not pending.empty():
                item = pending.get_nowait()
                kind = item[0]
                if kind == "log":
                    append_log(item[1])
                elif kind == "restored":
                    _, ident, original_password, temp_key_path, delete_temp_keys, done_event = item
                    row = self.targets.get(ident)
                    if row is not None:
                        if original_password:
                            row["password"] = original_password
                        row["exclusive"] = None
                        row["failures"] = 0
                        row["paused"] = False
                        row["proc_password_failed"] = False
                        row["proc_password_blocked"].clear()
                        row["due"] = 0
                        self.persist()
                        if delete_temp_keys and temp_key_path:
                            still_used = any(
                                (other.get("exclusive") or {}).get("temp_key_path") == temp_key_path
                                for other in self.targets.values()
                            )
                            if not still_used and os.path.isfile(temp_key_path):
                                try:
                                    os.unlink(temp_key_path)
                                    append_log(f"已清理不再使用的本地临时私钥：{temp_key_path}")
                                except OSError:
                                    pass
                        self.refresh_overview()
                        self.render()
                    done_event.set()
                elif kind == "done":
                    _, job_idents, restored_count = item
                    for ident in job_idents:
                        row = self.targets.get(ident)
                        if row is not None:
                            row["exclusive_busy"] = False
                            row["due"] = 0
                    self.action_busy = False
                    dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
                    close_btn.configure(text="完成并关闭", state="normal")
                    append_log(f"完成：成功恢复 {restored_count} / {len(job_idents)} 台机器的原始公钥与密码。")
                    self.render()
                    return
            dialog.after(150, poll)

        def submit():
            if not eligible:
                messagebox.showinfo("无需恢复", "选中的机器当前均未处于独占锁定状态。", parent=dialog)
                return
            if not messagebox.askyesno(
                "确认一键恢复解锁",
                f"即将把 {len(eligible)} 台机器恢复为锁定前的原始公钥和原始密码，并清理远端备份目录。\n\n确认立即恢复吗？",
                parent=dialog,
            ):
                return
            if self.action_busy:
                return
            self.action_busy = True
            submit_btn.configure(state="disabled")
            close_btn.configure(state="disabled")
            dialog.protocol("WM_DELETE_WINDOW", lambda: None)
            jobs = []
            for ident in eligible:
                row = self.targets[ident]
                row["exclusive_busy"] = True
                row["generation"] = row.get("generation", 0) + 1
                row["in_flight"] = False
                jobs.append((ident, dict(row)))
            threading.Thread(target=worker, args=(jobs, cleanup_key_var.get()), daemon=True).start()
            poll()

        submit_btn = ttk.Button(bottom, text="确认一键恢复解锁", style="Primary.TButton", command=submit)
        submit_btn.pack(side="right")
        self.show_dialog(dialog, 740, 520)

    def exclusive_info_dialog(self):
        selected = self.table.selection()
        candidates = [self.targets[ident] for ident in selected if self.targets[ident].get("exclusive")]
        if not candidates:
            candidates = [row for row in self.targets.values() if row.get("exclusive")]
        if not candidates:
            messagebox.showinfo("独占状态", "当前没有处于独占锁定状态的机器。")
            return

        dialog = self.make_dialog("独占锁定凭据与状态", 740, 480, min_w=640, min_h=400)
        container = ttk.Frame(dialog, padding=16)
        container.pack(fill="both", expand=True)

        show_secret = tk.BooleanVar(value=False)
        bar = ttk.Frame(container)
        bar.pack(side="bottom", fill="x", pady=(10, 0))
        box_wrap, box = self.make_scrolled_text(
            container, height=12, wrap="word", font=("Consolas", 10),
            bg="#142338", fg="#d8e8fa", relief="flat", padx=12, pady=10
        )
        box_wrap.pack(fill="both", expand=True)

        def build_text(reveal):
            lines = []
            for row in candidates:
                info = row["exclusive"]
                ip, port, user = row["target"]
                pw_display = row["password"] if reveal else "••••••••（点击下方「显示明文密码」查看）"
                lines.append(f"机器：{ip}:{port}  用户：{user}  状态：{self.exclusive_label(row)}")
                lines.append(f"  锁定时间：{info.get('locked_at', '未知')}")
                lines.append(f"  远端备份：{info.get('remote_backup_dir', '未知')}")
                lines.append(f"  临时密码：{pw_display}")
                if info.get("temp_key_path"):
                    lines.append(f"  本地私钥：{info['temp_key_path']}")
                lines.append(f"  登录命令：{self._format_ssh_command(row['target'], info.get('temp_key_path'))}")
                lines.append("")
            return "\n".join(lines).rstrip()

        def refresh_text():
            self.set_text(box, build_text(show_secret.get()))

        refresh_text()

        ttk.Checkbutton(bar, text="显示明文密码", variable=show_secret, command=refresh_text).pack(side="left")
        ttk.Button(bar, text="关闭", command=dialog.destroy).pack(side="right", padx=(8, 0))
        copy_info_btn = ttk.Button(bar, text="复制连接信息（含密码）", style="Primary.TButton")
        copy_info_btn.configure(
            command=lambda: self._copy_to_clipboard(build_text(True), parent=dialog, button=copy_info_btn, original_label="复制连接信息（含密码）")
        )
        copy_info_btn.pack(side="right")
        ttk.Button(
            bar,
            text="打开密钥目录",
            command=lambda: self._open_directory(exclusive.default_keys_dir(), parent=dialog),
        ).pack(side="right", padx=(0, 8))
        dialog.bind("<Escape>", lambda _e: dialog.destroy())
        self.show_dialog(dialog, 740, 480)

    def batch_dialog(self, kind):
        selected = self.table.selection()
        if not selected:
            messagebox.showinfo("选择机器", "请先选择一台或多台机器。")
            return
        if self.action_busy:
            messagebox.showinfo("操作进行中", "请等待当前批量操作结束。")
            return
        rows = [dict(self.targets[ident]) for ident in selected]
        dialog = self.make_dialog({"wall": "发送通知", "cache": "释放 host 页缓存", "kill": "结束 NPU 进程"}[kind], 760, 600, min_w=680, min_h=520)
        ttk.Label(dialog, text=f"目标机器 · {len(rows)} 台", font=("Microsoft YaHei UI", 12, "bold")).pack(anchor="w", padx=16, pady=(16, 0))
        targets = tk.Text(dialog, height=6, wrap="word", relief="flat", padx=10, pady=8)
        targets.pack(fill="both", expand=True, padx=16, pady=12)
        plans = []
        for row in rows:
            processes = list({p["pid"]: p for p in (row.get("resources") or {}).get("processes", [])}.values())
            plans.append((row, processes))
            targets.insert("end", f"{row['target'][0]}:{row['target'][1]}  用户 {row['target'][2]}\n")
            if kind == "kill":
                for process in processes:
                    targets.insert("end", f"  PID {process['pid']}  {process['name']}  {process.get('cwd', '')}\n")
                if not processes:
                    targets.insert("end", "  没有可确认的 NPU 占用进程，将跳过\n")
        targets.configure(state="disabled")
        force = tk.BooleanVar(value=False)
        if kind == "kill":
            ttk.Label(dialog, text="结束以上进程会中断其任务。默认发送 SIGTERM。确认后仅处理这里列出的进程。").pack(padx=16)
            ttk.Checkbutton(dialog, text="强制结束（SIGKILL）", variable=force).pack(padx=16)
        if kind == "cache":
            ttk.Label(dialog, text="执行 sync 后写入 drop_caches=1，仅释放可回收的文件页缓存。\n文件内容和进程继续保留。需要 root 权限，后续磁盘读取可能暂时增加。").pack(padx=16)
        notice = tk.Text(dialog, height=4, wrap="word")
        if kind == "wall":
            notice.pack(fill="x", padx=16)
            notice.insert("1.0", actions.DEFAULT_NOTICE)
            ttk.Label(dialog, text="wall 广播给目标机器上接收通知的登录终端。").pack(padx=16)
        button_bar = ttk.Frame(dialog)
        button_bar.pack(side="bottom", fill="x", padx=16, pady=(6, 12))
        close_btn = ttk.Button(button_bar, text="取消", command=dialog.destroy)
        close_btn.pack(side="right", padx=(8, 0))
        result = tk.Text(dialog, height=6, wrap="word", state="disabled")
        result.pack(fill="both", expand=True, padx=16, pady=(8, 4))
        pending = queue.Queue()

        def worker(jobs):
            for row, remote_command in jobs:
                address = f"{row['target'][0]}:{row['target'][1]}"
                try:
                    pending.put(f"{address}  正在连接并执行，请等待…")
                    output = actions.run(row, remote_command, kind=kind,
                                         on_output=lambda text, host=address: pending.put(f"{host}  {text.strip()}"))
                    pending.put(f"{address}  命令已正常结束" if output.strip() else
                                f"{address}  命令执行成功（通知是否被阅读无法确认）")
                except Exception as exc:
                    pending.put(f"{address}  失败或结果未确认：{exc}")
            pending.put(None)

        def poll():
            while not pending.empty():
                value = pending.get_nowait()
                if value is None:
                    self.action_busy = False
                    dialog.protocol("WM_DELETE_WINDOW", dialog.destroy)
                    close_btn.configure(text="完成并关闭", state="normal")
                    return
                result.configure(state="normal")
                result.insert("end", value + "\n")
                result.see("end")
                result.configure(state="disabled")
            dialog.after(200, poll)

        def submit():
            jobs = []
            try:
                for row, processes in plans:
                    if kind == "kill" and not processes:
                        continue
                    jobs.append((row, actions.command(kind, processes, notice.get("1.0", "end-1c"), force.get())))
            except (ValueError, KeyError, TypeError) as exc:
                messagebox.showerror("无法执行", str(exc), parent=dialog)
                return
            if not jobs:
                messagebox.showinfo("无需执行", "选中的机器没有可处理的进程。", parent=dialog)
                return
            if self.action_busy:
                return
            self.action_busy = True
            button.configure(state="disabled")
            close_btn.configure(state="disabled")
            dialog.protocol("WM_DELETE_WINDOW", lambda: None)
            threading.Thread(target=worker, args=(jobs,), daemon=True).start()
            poll()

        button = ttk.Button(button_bar, text="确认发送" if kind == "wall" else "确认执行", style="Primary.TButton", command=submit)
        button.pack(side="right")
        dialog.bind("<Escape>", lambda _e: (not self.action_busy) and dialog.destroy())
        self.show_dialog(dialog, 760, 600)

    def make_table(self, parent, columns, widths, height, expand=False):
        container = ttk.Frame(parent)
        container.pack(fill="both", expand=expand)
        table = ttk.Treeview(container, columns=columns, show="headings", height=height, selectmode="browse")
        for name, width in zip(columns, widths):
            table.heading(name, text=name, anchor="center")
            table.column(name, width=width, minwidth=45, anchor="center")
        scroll = ttk.Scrollbar(container, command=table.yview)
        table.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        horizontal = ttk.Scrollbar(container, orient="horizontal", command=table.xview)
        table.configure(xscrollcommand=horizontal.set)
        horizontal.pack(side="bottom", fill="x")
        table.pack(fill="both", expand=True)
        table.tag_configure("busy", foreground="#ab5311")
        table.tag_configure("ok", foreground="#147861")
        table.tag_configure("unknown", foreground="#68788a")
        return table

    def open_details(self, event=None):
        if self.table.selection():
            self.render()
            self.detail_tabs.focus_set()

    def refresh_overview(self):
        online = sum(row.get("connection_status") == "连接成功" for row in self.targets.values())
        known = [row for row in self.targets.values() if (row.get("resources") or {}).get("devices")]
        busy = sum(summarize(row["resources"])[0].startswith(("有进程占用", "有负载")) for row in known)
        locked = sum(bool(row.get("exclusive")) and row["exclusive"].get("state") == "locked" for row in self.targets.values())
        summary = f"机器 {len(self.targets)} 台    ·    已连接 {online} 台    ·    有占用或负载 {busy} 台    ·    占用未知 {len(self.targets) - len(known)} 台"
        if locked:
            summary += f"    ·    已独占 {locked} 台"
        self.summary.configure(text=summary)
        for ident, row in self.targets.items():
            self.table.set(ident, "独占状态", self.exclusive_label(row))
            values = summarize(row.get("resources"))
            for column, value in zip(("占用状态", "占用 NPU", "负载未归属", "平均利用率", "显存 GiB", "进程数"), values):
                self.table.set(ident, column, value)
            tag = "unknown" if values[0] == "未知" else "ok"
            if values[0].startswith(("有进程占用", "有负载")) or "异常" in values[0]:
                tag = "busy"
            self.table.item(ident, tags=(tag,))

    def set_text(self, widget, value):
        widget.configure(state="normal")
        widget.delete("1.0", tk.END)
        widget.insert("1.0", value)
        widget.configure(state="disabled")

    def render(self, event=None):
        selected_process = self.process_table.selection()
        previous_pid = self.process_table.set(selected_process[0], "PID") if selected_process else None
        for table in (self.device_table, self.process_table):
            table.delete(*table.get_children())
        self.set_text(self.process_details, "")
        self.set_text(self.raw_text, "")
        selected = self.table.selection()
        names = [self.table.set(ident, "地址") for ident in selected]
        self.selected_label.configure(text=f"已选 {len(names)} 台机器")
        self.operation_menu.configure(state="normal" if names else "disabled")
        has_locked = any(bool(self.targets[ident].get("exclusive")) for ident in selected)
        self.operation_popup.entryconfigure("一键恢复解锁…", state="normal" if has_locked else "disabled")
        for button in self.single_buttons:
            button.configure(state="normal" if len(names) == 1 else "disabled")
        self.refresh_overview()
        if not selected:
            self.selection_title.configure(text="选择机器查看资源")
            self.resource_status.configure(text="")
            return
        focused = self.table.focus()
        active = focused if focused in selected else selected[0]
        row = self.targets[active]
        self.active_machine = active
        self.selection_title.configure(text=f"{row['target'][0]}  ·  NPU 资源")
        data = row.get("resources") or {}
        self.resource_status.configure(text=row.get("resource_status", "等待连接与采集"))
        devices = data.get("devices", [])
        processes = data.get("processes", [])
        for device in devices:
            self.device_table.insert("", "end", values=(
                device["id"], device["name"], device["occupation"], device["health"],
                device["utilization"], device["memory"], device["temperature"], device["power"]),
                tags=("busy" if device["occupation"] != "未发现占用进程" else "ok",))
        for index, process in enumerate(processes):
            self.process_table.insert("", "end", iid=str(index), values=(
                process["device"], process["pid"], process["name"], process["memory"], process["cwd"]))
        self.set_text(self.raw_text, data.get("raw", ""))
        for index, process in enumerate(processes):
            if str(process["pid"]) == previous_pid:
                self.process_table.selection_set(str(index))
                self.show_process()

    def show_process(self, event=None):
        machine = self.table.selection()
        selected = self.process_table.selection()
        if machine and selected:
            process = self.targets[self.active_machine]["resources"]["processes"][int(selected[0])]
            self.set_text(self.process_details, f"PID {process['pid']} · {process['name']}\n工作目录  {process['cwd']}\n可执行文件  {process['executable']}")

    def persist(self):
        try:
            storage.save(self.targets.values())
        except Exception as exc:
            messagebox.showerror("保存失败", f"本次修改尚未保存到磁盘。\n{exc}")

    def insert(self, row):
        self.sequence += 1
        ident = str(self.sequence)
        row.setdefault("failures", 0)
        row.setdefault("paused", False)
        row.setdefault("exclusive", None)
        row["exclusive_busy"] = False
        row["generation"] = 0
        row["in_flight"] = False
        row["proc_password_blocked"] = threading.Event()
        if row.get("proc_password_failed", False):
            row["proc_password_blocked"].set()
        if row["paused"]:
            row["due"] = float("inf")
            row["connection_status"] = "已暂停，请编辑连接并保存重连"
        self.targets[ident] = row
        ip, port, user = row["target"]
        address = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
        self.table.insert("", "end", iid=ident, values=(address, "等待连接", self.exclusive_label(row), "未知", "—", "—", "—", "—", "—", "—"))
        if row["paused"]:
            self.table.set(ident, "连接状态", "已暂停")
        if not self.table.selection():
            self.table.selection_set(ident)
        self.render()

    def new_machine(self):
        self.editing = None
        for entry, value in zip(self.fields, ("", "22", "root", "")):
            entry.delete(0, tk.END)
            entry.insert(0, value)
        self.center_window(self.entry_window, 460, 360, parent=self.root, fit_content=True)
        self.entry_window.deiconify()
        self.entry_window.lift()
        self.fields[0].focus_set()

    def edit(self):
        if len(self.table.selection()) != 1:
            messagebox.showinfo("选择一台机器", "请在概览中选择一台机器进行编辑。")
            return
        self.center_window(self.entry_window, 460, 360, parent=self.root, fit_content=True)
        self.entry_window.deiconify()
        self.entry_window.lift()
        if not self.table.selection():
            return
        self.editing = self.table.selection()[0]
        row = self.targets[self.editing]
        for field, value in zip(self.fields, (*row["target"], row["password"])):
            field.delete(0, tk.END)
            field.insert(0, value)
        self.fields[0].focus_set()

    def details(self):
        if self.table.selection():
            messagebox.showinfo("连接结果", self.targets[self.table.selection()[0]].get("connection_status", "等待连接"))

    def add(self):
        ip, port, user, password = [e.get() for e in self.fields]
        try:
            ip = str(ipaddress.ip_address(ip.strip()))
            port = int(port)
            if not 1 <= port <= 65535 or not user.strip() or not password:
                raise ValueError
        except ValueError:
            messagebox.showerror("输入有误", "请填写有效 IP、端口（1–65535）、用户名和密码。")
            return
        target = (ip, port, user.strip())
        existing = next((ident for ident, row in self.targets.items()
                         if row["target"] == target), None)
        ident = self.editing or existing
        if existing and existing != ident:
            messagebox.showerror("机器已存在", "请编辑已有的机器记录。")
            return
        key = None
        preserved_exclusive = None
        if ident in self.targets:
            old = self.targets.pop(ident)
            if old["target"][:2] == target[:2]:
                key = old["key"]
            if old["target"] == target:
                preserved_exclusive = old.get("exclusive")
            self.table.delete(ident)
        self.editing = None
        self.fields[3].delete(0, tk.END)
        self.insert(dict(target=target, password=password, key=key, due=0, exclusive=preserved_exclusive))
        self.persist()
        self.entry_window.withdraw()

    def remove(self):
        for ident in self.table.selection():
            self.targets.pop(ident)
            self.table.delete(ident)
            if self.editing == ident:
                self.editing = None
        self.persist()
        self.render()

    def probe(self, ident, target, password, known, elevation=None, generation=None):
        ip, port, user = target
        status, key, pause = "连接成功", None, False
        resources, resource_status = None, "等待采集"
        try:
            with socket.create_connection((ip, port), timeout=5) as sock:
                with paramiko.Transport(sock) as transport:
                    transport.auth_timeout = 5
                    transport.banner_timeout = 5
                    transport.start_client(timeout=7)
                    actual = transport.get_remote_server_key()
                    if known is None:
                        status, key = "等待确认主机指纹", fingerprint(actual)
                    elif fingerprint(actual) != known:
                        status, pause = "连接失败：主机指纹已改变", True
                    else:
                        transport.auth_password(user, password)
                        if not transport.is_authenticated():
                            status, pause = "连接失败：需要额外认证", False
                        else:
                            try:
                                resources = npu.collect(transport, elevation=elevation)
                                resource_status = resources["warning"] or f"采集成功 · {len(resources['devices'])} 个设备单元 · {len(resources['processes'])} 条占用记录"
                            except npu.SudoError as exc:
                                resource_status = f"NPU 采集权限不足（SSH 已连接）：{exc}"
                            except Exception as exc:
                                resource_status = f"NPU 采集失败（SSH 已连接）：{exc}"
        except paramiko.BadAuthenticationType as exc:
            status, pause = "认证失败：服务器不支持密码登录，允许方式 " + ", ".join(exc.allowed_types), False
        except paramiko.AuthenticationException:
            status, pause = "认证失败：用户名或密码错误，或服务器禁止该账户登录（服务器未提供具体原因）", False
        except ConnectionRefusedError:
            status = "连接失败：端口拒绝连接，请检查 SSH 服务及端口"
        except TimeoutError:
            status = "连接超时：请检查 IP、网络、防火墙及服务器响应"
        except OSError as exc:
            status = f"网络连接失败：{exc}"
        except EOFError:
            status = "连接中断：服务器提前关闭了连接"
        except paramiko.SSHException as exc:
            status = f"SSH 协议或握手失败：{exc}"
        except Exception as exc:
            status, pause = f"检测失败：{type(exc).__name__}", False
        finally:
            if generation is None:
                self.events.put((ident, status, key, pause, resources, resource_status))
            else:
                self.events.put((ident, status, key, pause, resources, resource_status, generation))

    def tick(self):
        while not self.events.empty():
            event = self.events.get_nowait()
            ident, status, key, pause, resources, resource_status = event[:6]
            generation = event[6] if len(event) > 6 else None
            row = self.targets.get(ident)
            if row is None:
                continue
            if generation is not None and generation != row.get("generation", 0):
                continue
            row["in_flight"] = False
            single_retry = row.pop("single_retry", False)
            if row.get("proc_password_failed", False) != row["proc_password_blocked"].is_set():
                row["proc_password_failed"] = row["proc_password_blocked"].is_set()
                self.persist()
            previous = (row["failures"], row["paused"])
            due = time.monotonic() + 10
            if key:
                address = self.table.set(ident, "地址")
                if messagebox.askyesno("首次连接", f"{address}\n\n{key}\n\n请与管理员提供的 SSH 主机指纹核对。信任此主机吗？"):
                    row["key"], due = key, 0
                    if single_retry:
                        row["single_retry"] = True
                    self.persist()
                else:
                    status, pause = "已暂停：未信任主机", True
            display_status = "已连接"
            if status == "连接成功":
                row["failures"] = 0
            elif not key and not pause:
                if single_retry:
                    row["failures"] = max(row["failures"] + 1, 4)
                    pause = True
                    display_status = "已暂停 · 重连失败"
                    status += "；单次重连失败，已暂停，可重新连接或编辑连接"
                else:
                    row["failures"] += 1
                    pause = row["failures"] >= 4
                    display_status = "已暂停 · 重试耗尽" if pause else f"待重试 {row['failures']}/3"
                    status += "；" + ("已重试 3 次，请编辑连接并保存重连" if pause else f"10 秒后重试 {row['failures']}/3")
            else:
                display_status = "已暂停" if pause else "准备连接"
            row["paused"] = pause
            if previous != (row["failures"], row["paused"]):
                self.persist()
            row["connection_status"] = status
            row["resources"] = resources
            row["resource_status"] = resource_status if status == "连接成功" else status
            row["due"] = float("inf") if pause else due
            self.table.set(ident, "连接状态", display_status)
            self.table.set(ident, "最近检测", datetime.now().strftime("%H:%M:%S"))
            self.refresh_overview()
            if ident in self.table.selection():
                self.render()
        for ident, row in self.targets.items():
            if not row["paused"] and not row["in_flight"] and not row.get("exclusive_busy") and row["due"] <= time.monotonic():
                row["due"] = float("inf")
                row["in_flight"] = True
                if not row["key"] or self.table.set(ident, "最近检测") == "—":
                    self.table.set(ident, "连接状态", "正在连接")
                threading.Thread(target=self.probe, daemon=True, args=(
                    ident, row["target"], row["password"], row["key"], dict(row), row.get("generation", 0)
                )).start()
        self.root.after(200, self.tick)


if __name__ == "__main__":
    window = tk.Tk()
    Monitor(window)
    window.mainloop()
