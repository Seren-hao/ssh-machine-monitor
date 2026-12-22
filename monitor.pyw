import base64
import calendar
import concurrent.futures
import ctypes
from ctypes import wintypes
import hashlib
import ipaddress
import os
from pathlib import Path
import queue
import socket
import subprocess
import threading
import time
import tkinter as tk
from datetime import datetime, timedelta
from tkinter import filedialog, messagebox, ttk

import paramiko
import storage
import npu
import ssh_auth
import ssh_keys
from overview import summarize


def fingerprint(key):
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


ERROR_ALREADY_EXISTS = 183


def acquire_single_instance_lock(name="Local\\AscendMachineMonitorSingleInstance"):
    if os.name != "nt":
        return None
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.CreateMutexW.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    handle = kernel32.CreateMutexW(None, False, name)
    if not handle:
        return None
    if ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
        kernel32.CloseHandle(handle)
        return False
    return handle


def release_single_instance_lock(handle):
    if os.name != "nt" or not handle:
        return
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.CloseHandle(handle)
    except Exception:
        pass


ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001


def set_prevent_idle_sleep(enabled):
    if os.name != "nt":
        return False
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.SetThreadExecutionState.argtypes = [wintypes.DWORD]
        kernel32.SetThreadExecutionState.restype = wintypes.DWORD
        flags = (ES_CONTINUOUS | ES_SYSTEM_REQUIRED) if enabled else ES_CONTINUOUS
        return bool(kernel32.SetThreadExecutionState(flags))
    except Exception:
        return False


class Monitor:
    def __init__(self, root):
        self.root = root
        root.title("Ascend 机器监控 v0.11.1 · macOS 监控版")
        root.minsize(960, 620)
        root.configure(bg="#f3f6fa")
        self.center_window(root, 1280, 840)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure(".", font=("PingFang SC", 10))
        style.configure("TFrame", background="#f3f6fa")
        style.configure("TLabel", background="#f3f6fa", foreground="#24354b")
        style.configure("TLabelframe", background="#f3f6fa", bordercolor="#cfdbe8")
        style.configure("TLabelframe.Label", background="#f3f6fa", foreground="#1f3b5c", font=("PingFang SC", 10, "bold"))
        style.configure("TCheckbutton", background="#f3f6fa", foreground="#24354b")
        style.map("TCheckbutton", background=[("active", "#f3f6fa")])
        style.configure("TRadiobutton", background="#f3f6fa", foreground="#24354b")
        style.map("TRadiobutton", background=[("active", "#f3f6fa")])
        style.configure("TMenubutton", padding=(10, 5), background="#ffffff", borderwidth=1)
        style.configure("Title.TLabel", font=("PingFang SC", 16, "bold"))
        style.configure("Summary.TLabel", foreground="#526b85")
        style.configure("TButton", padding=(12, 5), background="#ffffff", borderwidth=1)
        style.configure("Primary.TButton", background="#2463ba", foreground="white")
        style.map("Primary.TButton", background=[("active", "#174b94")])
        style.configure("Treeview", rowheight=30, background="white", fieldbackground="white", borderwidth=0)
        style.configure("Treeview.Heading", padding=7, background="#e8eef6", foreground="#52667f", relief="flat")
        style.map("Treeview", background=[("selected", "#dbeafe")], foreground=[("disabled", "#999999")])
        style.configure("TNotebook", background="#f3f6fa", borderwidth=0)
        style.configure("TNotebook.Tab", padding=(14, 5), background="#e8eef6")
        style.map("TNotebook.Tab", background=[("selected", "#ffffff")])
        frame = ttk.Frame(root, padding=(16, 12, 16, 10))
        frame.pack(fill="both", expand=True)
        header = ttk.Frame(frame)
        header.pack(fill="x")
        ttk.Label(header, text="Ascend 机器监控", style="Title.TLabel").pack(side="left")
        ttk.Button(header, text="＋ 添加机器", style="Primary.TButton", command=self.new_machine).pack(side="right")
        summary_row = ttk.Frame(frame)
        summary_row.pack(fill="x", pady=(4, 6))
        self.summary = ttk.Label(summary_row, text="添加机器开始监控", style="Summary.TLabel")
        self.summary.pack(side="left")
        self.schedule_banner = ttk.Label(summary_row, text="", foreground="#ab5311")
        self.schedule_banner.pack(side="right")
        toolbar = ttk.Frame(frame)
        toolbar.pack(fill="x", pady=(0, 8))
        ttk.Label(toolbar, text="分组：").pack(side="left")
        self.group_var = tk.StringVar(value=storage.ALL_GROUP)
        self.group_selector = ttk.Combobox(toolbar, textvariable=self.group_var, state="readonly", width=18)
        self.group_selector.pack(side="left", padx=(2, 6))
        self.group_selector.bind("<<ComboboxSelected>>", self.on_group_selected)
        ttk.Button(toolbar, text="管理分组…", command=self.manage_groups_dialog).pack(side="left")
        self.group_monitor_hint = ttk.Label(toolbar, text="", foreground="#2463ba")
        self.group_monitor_hint.pack(side="left", padx=(10, 0))
        self.single_buttons = []
        for title, callback in [("编辑连接", self.edit), ("连接诊断", self.details)]:
            button = ttk.Button(toolbar, text=title, command=callback, state="disabled")
            button.pack(side="right", padx=(6, 0))
            self.single_buttons.append(button)
        self.selected_label = ttk.Label(toolbar, text="右键选中行操作", style="Summary.TLabel")
        self.selected_label.pack(side="right", padx=(0, 8))
        menu = tk.Menu(root, tearoff=False)
        menu.add_command(label="重新连接", command=self.reconnect_selected)
        menu.add_command(label="设置所属分组…", command=self.set_groups_dialog)
        menu.add_command(label="移除机器…", command=self.confirm_remove)
        self.operation_popup = menu
        self.action_busy = False
        ttk.Label(
            frame,
            text="自动刷新 · 10 秒  ｜  仅监控当前所选分组  ｜  右键选中行执行操作  ｜  左键拖动 / Ctrl / Shift 多选，Ctrl+A 全选  ｜  点击表头排序，拖动分隔线调高度",
            style="Summary.TLabel",
            anchor="w",
        ).pack(side="bottom", fill="x", pady=(6, 0))
        panes = ttk.Panedwindow(frame, orient="vertical")
        panes.pack(fill="both", expand=True)
        fleet = ttk.Frame(panes)
        detail = ttk.Frame(panes, padding=(0, 8, 0, 0))
        panes.add(fleet, weight=1)
        panes.add(detail, weight=1)
        self._column_labels = {
            "地址": "地址",
            "分组": "分组",
            "连接状态": "连接状态",
            "占用状态": "占用状态",
            "占用 NPU": "占用 / 总单元",
            "负载未归属": "负载未归属",
            "平均利用率": "平均利用率",
            "显存 GiB": "显存 GiB",
            "进程数": "进程数",
            "最近检测": "最近检测",
        }
        self.sort_column = "地址"
        self.sort_reverse = False
        self.table = self.make_table(fleet,
            tuple(self._column_labels.keys()),
            (145, 105, 112, 115, 112, 92, 92, 122, 66, 84), 5, expand=True)
        self._update_sort_headings()
        self.table.configure(selectmode="extended")
        self._drag_anchor = None
        self._drag_from_empty = False
        self._drag_start_y = 0
        self._drag_active = False
        self._drag_ctrl = False
        self._drag_base_selection = ()
        self.table.bind("<<TreeviewSelect>>", self.render)
        self.table.bind("<ButtonPress-1>", self._on_table_b1_press)
        self.table.bind("<B1-Motion>", self._on_table_b1_drag)
        self.table.bind("<ButtonRelease-1>", self._on_table_b1_release)
        self.table.bind("<Double-1>", self.open_details)
        self.table.bind("<Control-a>", self.select_all)
        self.table.bind("<Control-A>", self.select_all)
        if root.tk.call("tk", "windowingsystem") == "aqua":
            self.table.bind("<Button-2>", self.open_context_menu)
            self.table.bind("<Command-a>", self.select_all)
        self.table.bind("<Button-3>", self.open_context_menu)
        root.bind_all("<MouseWheel>", self._on_mousewheel)
        root.bind_all("<Shift-MouseWheel>", lambda e: self._on_mousewheel(e, horizontal=True))
        detail_head = ttk.Frame(detail)
        detail_head.pack(fill="x", pady=(0, 4))
        self.selection_title = ttk.Label(detail_head, text="选择机器查看资源", font=("PingFang SC", 11, "bold"))
        self.selection_title.pack(side="left", anchor="n")
        self.resource_status = ttk.Label(detail_head, text="", wraplength=900, style="Summary.TLabel")
        self.resource_status.pack(side="left", padx=(14, 0), anchor="n")
        detail.bind("<Configure>", lambda event: self.resource_status.configure(wraplength=max(260, event.width - 230)))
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
        self.process_details_card = tk.Frame(processes, bg="#cfdbe8", bd=0, padx=1, pady=1)
        card_inner = tk.Frame(self.process_details_card, bg="#ffffff")
        card_inner.pack(fill="both", expand=True)
        card_header = tk.Frame(card_inner, bg="#edf3fb", padx=10, pady=4)
        card_header.pack(fill="x")
        self.process_details_title = tk.Label(
            card_header, text="", bg="#edf3fb", fg="#153f75",
            font=("PingFang SC", 9, "bold"), anchor="w",
        )
        self.process_details_title.pack(side="left", fill="x", expand=True)
        tk.Button(
            card_header, text="收起 ✕", command=self.hide_process_details,
            bg="#edf3fb", fg="#526b85", activebackground="#dce8f8", activeforeground="#153f75",
            relief="flat", borderwidth=0, cursor="hand2", font=("PingFang SC", 9), padx=6, pady=0,
        ).pack(side="right")
        card_body = tk.Frame(card_inner, bg="#ffffff", padx=10, pady=5)
        card_body.pack(fill="both", expand=True)
        self.process_details = tk.Text(
            card_body, height=4, wrap="word",
            font=("PingFang SC", 9), bg="#ffffff", fg="#1f2937",
            relief="flat", borderwidth=0, highlightthickness=0,
            tabs=("82",), spacing1=1, spacing3=2,
        )
        self.process_details_scroll = ttk.Scrollbar(card_body, orient="vertical", command=self.process_details.yview)

        def _sync_details_scroll(first, last):
            self.process_details_scroll.set(first, last)
            if float(first) <= 0.0 and float(last) >= 1.0:
                if self.process_details_scroll.winfo_manager():
                    self.process_details_scroll.pack_forget()
            elif not self.process_details_scroll.winfo_manager():
                self.process_details_scroll.pack(side="right", fill="y", before=self.process_details)

        self.process_details.configure(yscrollcommand=_sync_details_scroll, state="disabled")
        self.process_details.pack(side="left", fill="both", expand=True)
        self.process_details.tag_configure("lbl", foreground="#526b85", font=("PingFang SC", 9, "bold"), lmargin1=2, lmargin2=82)
        self.process_details.tag_configure("accent", foreground="#1d4ed8", font=("PingFang SC", 9, "bold"), lmargin1=2, lmargin2=82)
        self.process_details.tag_configure("val", foreground="#1f2937", font=("PingFang SC", 9), lmargin1=2, lmargin2=82)
        self.process_details.tag_configure("cont", foreground="#334155", font=("PingFang SC", 9), lmargin1=82, lmargin2=82)
        self._process_details_visible = False

        self.process_table = self.make_table(processes,
            ("NPU", "PID", "进程名", "显存 MB", "工作目录"), (60, 85, 160, 90, 500), 4, expand=True)
        self.process_table_container = self.process_table.master
        for fixed_col in ("NPU", "PID", "进程名", "显存 MB"):
            self.process_table.column(fixed_col, stretch=False)
        self.process_table.column("工作目录", anchor="w", stretch=True)
        self.process_table.heading("工作目录", anchor="w")
        self.process_table.bind("<<TreeviewSelect>>", self.show_process)
        self.process_table.bind("<Button-1>", self._on_process_table_click)
        self.process_table.bind("<Escape>", lambda _e: self.hide_process_details())
        self.raw_text = tk.Text(raw, wrap="none", font=("Menlo", 10), bg="#142338", fg="#d8e8fa", height=8)
        raw_vscroll = ttk.Scrollbar(raw, orient="vertical", command=self.raw_text.yview)
        raw_vscroll.pack(side="right", fill="y")
        raw_scroll = ttk.Scrollbar(raw, orient="horizontal", command=self.raw_text.xview)
        raw_scroll.pack(side="bottom", fill="x")
        self.raw_text.pack(fill="both", expand=True)
        self.raw_text.configure(yscrollcommand=raw_vscroll.set, xscrollcommand=raw_scroll.set, state="disabled")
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
            ttk.Label(form, text=label).grid(row=i, column=0, sticky="w", padx=(0, 14), pady=8)
            entry = ttk.Entry(form, width=28, show="*" if i == 3 else "")
            entry.insert(0, value)
            entry.bind("<Return>", lambda _e: self.add())
            entry.grid(row=i, column=1, sticky="ew", pady=8)
            self.fields.append(entry)
        ttk.Label(form, text="SSH 私钥（可选）").grid(row=4, column=0, sticky="w", padx=(0, 14), pady=(8, 4))
        key_row = ttk.Frame(form)
        key_row.grid(row=4, column=1, sticky="ew", pady=(8, 4))
        self.ssh_key_var = tk.StringVar(value="")
        self._entry_key_display_map = {}
        self._entry_last_resolved_key = ""
        self._entry_is_locked = False
        self._entry_suppress_auto_check = False
        self.ssh_key_combo = ttk.Combobox(key_row, textvariable=self.ssh_key_var, width=22)
        self.ssh_key_combo.pack(side="left", fill="x", expand=True)
        ttk.Button(key_row, text="浏览…", command=self._browse_entry_ssh_key).pack(side="left", padx=(6, 0))
        self.auto_push_key_var = tk.BooleanVar(value=False)
        self.entry_key_status = ttk.Label(
            form,
            text="可选用已授权的本地私钥，留空使用密码",
            style="Summary.TLabel",
            wraplength=400,
        )
        self.entry_key_status.grid(row=6, column=1, sticky="w", pady=(0, 4))
        ttk.Label(form, text="所属分组").grid(row=7, column=0, sticky="w", padx=(0, 14), pady=(8, 4))
        self.groups_entry = ttk.Entry(form, width=28)
        self.groups_entry.bind("<Return>", lambda _e: self.add())
        self.groups_entry.grid(row=7, column=1, sticky="ew", pady=(8, 4))
        ttk.Label(form, text="多个分组用逗号分隔（可同时属于多个组），留空为未分组", style="Summary.TLabel").grid(
            row=8, column=1, sticky="w", pady=(0, 4)
        )
        self.entry_group_chips = ttk.Frame(form)
        self.entry_group_chips.grid(row=9, column=0, columnspan=2, sticky="ew", pady=(0, 6))
        self.edit_lock_hint = ttk.Label(form, text="", foreground="#b91c1c", wraplength=460)
        self.edit_lock_hint.grid(row=10, column=0, columnspan=2, sticky="w", pady=(0, 4))
        btn_row = ttk.Frame(form)
        btn_row.grid(row=11, column=0, columnspan=2, sticky="ew", pady=(10, 8))
        ttk.Button(btn_row, text="取消", command=self.entry_window.withdraw).pack(side="left")
        ttk.Button(btn_row, text="保存并连接", style="Primary.TButton", command=self.add).pack(side="right")
        ttk.Label(form, text="密码使用macOS 钥匙串加密保存", style="Summary.TLabel").grid(row=12, columnspan=2, pady=(2, 0))
        self.targets = {}
        self.events = queue.Queue()
        self._sleep_prevented = False
        self._last_schedule_notice = ""
        self.sequence = 0
        self.editing = None
        self.defined_groups = []
        self.active_group = storage.ALL_GROUP
        self._group_display_map = {}
        try:
            loaded_rows = storage.load()
        except Exception as exc:
            loaded_rows = []
            messagebox.showerror("读取保存信息失败", f"无法恢复机器信息，请检查配置文件或 macOS 钥匙串。\n{exc}")
        if loaded_rows:
            group_meta = storage.load_groups()
            self.defined_groups = list(group_meta.get("groups", []))
            self.active_group = group_meta.get("active_group", storage.ALL_GROUP)
        for row in loaded_rows:
            for g in storage.normalize_groups(row.get("groups")):
                if g not in self.defined_groups:
                    self.defined_groups.append(g)
        if self.active_group not in storage.RESERVED_GROUPS and self.active_group not in self.defined_groups:
            self.active_group = storage.ALL_GROUP
        for row in loaded_rows:
            self.insert(row)
        self.refresh_group_selector()
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        root.after(100, self.tick)

    def on_close(self):
        if self._sleep_prevented:
            set_prevent_idle_sleep(False)
            self._sleep_prevented = False
        self.root.destroy()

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

    def _on_mousewheel(self, event, horizontal=False):
        delta = getattr(event, "delta", 0)
        if not delta:
            return None
        try:
            target = event.widget.winfo_containing(event.x_root, event.y_root)
        except Exception:
            target = None
        if target is None:
            target = event.widget
        if target is None:
            return None
        if isinstance(target, (ttk.Combobox, ttk.Spinbox)) or "popdown" in str(target).lower():
            return None

        step = -int(delta / 120) if abs(delta) >= 120 else (-1 if delta > 0 else 1)
        cur = target
        while cur is not None:
            if isinstance(cur, (ttk.Combobox, ttk.Spinbox)) or "popdown" in str(cur).lower():
                return None
            if isinstance(cur, (ttk.Treeview, tk.Listbox, tk.Text, tk.Canvas)):
                try:
                    if horizontal:
                        first, last = cur.xview()
                        if last - first < 0.9999:
                            cur.xview_scroll(step * 3, "units")
                            return "break"
                    else:
                        if isinstance(cur, tk.Canvas) and not cur.cget("scrollregion"):
                            pass
                        else:
                            first, last = cur.yview()
                            if last - first < 0.9999:
                                units = step * (2 if isinstance(cur, tk.Canvas) else 3)
                                cur.yview_scroll(units, "units")
                                return "break"
                except tk.TclError:
                    pass
            if isinstance(cur, (tk.Tk, tk.Toplevel)):
                break
            cur = getattr(cur, "master", None)
        return None

    def _on_table_b1_press(self, event):
        self._drag_anchor = None
        self._drag_from_empty = False
        self._drag_active = False
        self._drag_ctrl = False
        self._drag_base_selection = ()
        region = self.table.identify_region(event.x, event.y)
        if region in ("heading", "separator"):
            return None
        if event.state & 0x0001:
            return None
        row_id = self.table.identify_row(event.y)
        self._drag_start_y = event.y
        self._drag_ctrl = bool(event.state & 0x0004)
        self._drag_base_selection = tuple(self.table.selection()) if self._drag_ctrl else ()
        if region in ("cell", "tree") and row_id:
            self._drag_anchor = row_id
            return None
        # Clicked empty space inside the table body: clear selection (unless Ctrl held) and allow drag-select from here.
        self._drag_from_empty = True
        if not self._drag_ctrl and self.table.selection():
            self.table.selection_remove(*self.table.selection())
            self.table.focus("")
            self.render()
        return "break"

    def _rows_overlapping_band(self, y_lo, y_hi):
        overlapping = []
        for cid in self.table.get_children():
            box = self.table.bbox(cid)
            if not box:
                continue
            row_top = box[1]
            row_bottom = box[1] + box[3]
            if row_bottom >= y_lo and row_top <= y_hi:
                overlapping.append(cid)
        return overlapping

    def _on_table_b1_drag(self, event):
        if not self._drag_anchor and not self._drag_from_empty:
            return None
        children = self.table.get_children()
        if not children:
            return None

        if self._drag_from_empty:
            if abs(event.y - self._drag_start_y) < 4 and not self._drag_active:
                return "break"
            self._drag_active = True
            row_id = self.table.identify_row(event.y)
            y_lo = min(self._drag_start_y, event.y)
            y_hi = max(self._drag_start_y, event.y)
            overlapping = self._rows_overlapping_band(y_lo, y_hi)
            if self._drag_anchor is None:
                if overlapping:
                    self._drag_anchor = overlapping[-1] if event.y <= self._drag_start_y else overlapping[0]
                elif row_id:
                    self._drag_anchor = row_id
            if not row_id:
                height = self.table.winfo_height()
                if event.y < 28:
                    self.table.yview_scroll(-1, "units")
                    row_id = self.table.identify_row(30) or children[0]
                elif height > 0 and event.y >= height - 4 and self._drag_anchor is not None and event.y > self._drag_start_y:
                    self.table.yview_scroll(1, "units")
                    row_id = self.table.identify_row(max(30, height - 10)) or children[-1]
                elif not overlapping:
                    if tuple(self.table.selection()) != self._drag_base_selection:
                        self.table.selection_set(self._drag_base_selection)
                    return "break"
                else:
                    row_id = overlapping[0] if event.y <= self._drag_start_y else overlapping[-1]
            if not self._drag_anchor or self._drag_anchor not in children or not row_id or row_id not in children:
                return "break"
        else:
            if self._drag_anchor not in children:
                return None
            row_id = self.table.identify_row(event.y)
            if not row_id:
                height = self.table.winfo_height()
                if event.y < 28:
                    self.table.yview_scroll(-1, "units")
                    row_id = self.table.identify_row(30) or children[0]
                elif height > 0 and event.y >= height - 4:
                    self.table.yview_scroll(1, "units")
                    row_id = self.table.identify_row(max(30, height - 10)) or children[-1]
                else:
                    return "break" if self._drag_active else None
            if not self._drag_active:
                if row_id == self._drag_anchor and abs(event.y - self._drag_start_y) < 6:
                    return None
                self._drag_active = True

        anchor_idx = children.index(self._drag_anchor)
        target_idx = children.index(row_id)
        lo, hi = (anchor_idx, target_idx) if anchor_idx <= target_idx else (target_idx, anchor_idx)
        dragged = list(children[lo : hi + 1])
        if self._drag_ctrl:
            merged = list(self._drag_base_selection)
            seen = set(merged)
            for item in dragged:
                if item not in seen:
                    seen.add(item)
                    merged.append(item)
            new_selection = tuple(merged)
        else:
            new_selection = tuple(dragged)
        if tuple(self.table.selection()) != new_selection:
            self.table.selection_set(new_selection)
        self.table.focus(row_id)
        self.table.see(row_id)
        return "break"

    def _on_table_b1_release(self, event):
        self._drag_anchor = None
        self._drag_from_empty = False
        self._drag_active = False
        self._drag_ctrl = False
        self._drag_base_selection = ()
        return None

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

    def all_group_names(self):
        names = list(self.defined_groups)
        seen = set(names)
        for row in self.targets.values():
            for group in row.get("groups", ()):
                if group not in seen:
                    seen.add(group)
                    names.append(group)
        names.sort(key=storage.group_sort_key)
        return names

    def is_in_active_group(self, row):
        if self.active_group == storage.ALL_GROUP:
            return True
        groups = row.get("groups", ())
        if self.active_group == storage.UNGROUPED_GROUP:
            return len(groups) == 0
        return self.active_group in groups

    def target_sort_key(self, row):
        ip, port, user = row["target"]
        try:
            parsed = ipaddress.ip_address(ip)
            return (0, parsed.version, int(parsed), int(port), user)
        except ValueError:
            return (1, 0, str(ip), int(port), user)

    def row_status_summary(self, row):
        values = list(summarize(row.get("resources")))
        if values[0] == "未知" and row.get("connection_status") == "连接成功":
            resource_status = row.get("resource_status", "")
            if resource_status.startswith("NPU 采集超时"):
                values[0] = "采集超时"
            elif resource_status.startswith("NPU 采集"):
                values[0] = "采集异常"
        if values[0] in ("驱动卡死", "采集异常", "采集超时"):
            tag = "error"
        elif values[0].startswith(("有进程占用", "有负载")) or "异常" in values[0]:
            tag = "busy"
        elif values[0] == "未知":
            tag = "unknown"
        else:
            tag = "ok"
        return tuple(values), tag

    def column_sort_value(self, row, column):
        values, _ = self.row_status_summary(row)
        if column == "分组":
            groups = row.get("groups", ())
            return (bool(groups), self.format_groups(row))
        if column == "连接状态":
            status = row.get("display_status") or ("已暂停" if row.get("paused") else "等待连接")
            return (True, status)
        if column == "占用状态":
            base = values[0].split(" · ")[0]
            rank = {
                "驱动卡死": 0,
                "采集异常": 1,
                "采集超时": 2,
                "有进程占用": 3,
                "有负载": 4,
                "未发现占用": 5,
                "未知": 6,
            }.get(base, 7)
            return (base != "未知", rank)
        if column == "占用 NPU":
            parts = values[1].split("/")
            if len(parts) == 2 and parts[0].strip().isdigit() and parts[1].strip().isdigit():
                return (True, (int(parts[0].strip()), int(parts[1].strip())))
            return (False, (-1, -1))
        if column == "负载未归属":
            if values[2].isdigit():
                return (True, int(values[2]))
            return (False, -1)
        if column == "平均利用率":
            if values[3].endswith("%"):
                try:
                    return (True, float(values[3][:-1]))
                except ValueError:
                    pass
            return (False, -1.0)
        if column == "显存 GiB":
            parts = values[4].split("/")
            if len(parts) == 2:
                try:
                    return (True, (float(parts[0].strip()), float(parts[1].strip())))
                except ValueError:
                    pass
            return (False, (-1.0, -1.0))
        if column == "进程数":
            if values[5].isdigit():
                return (True, int(values[5]))
            return (False, -1)
        if column == "最近检测":
            checked = row.get("last_checked", "—")
            return (checked != "—", checked)
        return (True, self.target_sort_key(row))

    def _update_sort_headings(self):
        for col, label in self._column_labels.items():
            arrow = ""
            if col == self.sort_column:
                arrow = " ▼" if self.sort_reverse else " ▲"
            self.table.heading(col, text=label + arrow, anchor="center", command=lambda c=col: self.sort_by_column(c))

    def sort_by_column(self, column):
        if column not in self._column_labels:
            return
        numeric_desc_first = {"占用 NPU", "负载未归属", "平均利用率", "显存 GiB", "进程数"}
        if self.sort_column == column:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_column = column
            self.sort_reverse = column in numeric_desc_first
        self._update_sort_headings()
        for idx, (ident, _row) in enumerate(self.visible_items()):
            if self.table.exists(ident):
                self.table.move(ident, "", idx)

    def visible_items(self):
        items = [(ident, row) for ident, row in self.targets.items() if self.is_in_active_group(row)]
        if self.sort_column == "地址":
            items.sort(key=lambda pair: self.target_sort_key(pair[1]), reverse=self.sort_reverse)
            return items
        present = []
        missing = []
        for ident, row in items:
            has_val, primary = self.column_sort_value(row, self.sort_column)
            bucket = present if has_val else missing
            bucket.append((primary, self.target_sort_key(row), ident, row))
        present.sort(key=lambda item: item[1])
        present.sort(key=lambda item: item[0], reverse=self.sort_reverse)
        missing.sort(key=lambda item: item[1])
        return [(ident, row) for _, _, ident, row in present] + [(ident, row) for _, _, ident, row in missing]

    def format_groups(self, row):
        groups = row.get("groups", ())
        return ", ".join(groups) if groups else "—"

    def persist_groups(self):
        try:
            storage.save_groups(self.all_group_names(), self.active_group)
        except Exception as exc:
            messagebox.showerror("保存分组失败", f"分组配置尚未保存到磁盘。\n{exc}")

    def refresh_group_selector(self):
        all_names = self.all_group_names()
        self.defined_groups = all_names
        if self.active_group not in storage.RESERVED_GROUPS and self.active_group not in all_names:
            self.active_group = storage.ALL_GROUP
        options = []
        mapping = {}
        total = len(self.targets)
        all_label = f"{storage.ALL_GROUP} ({total})"
        options.append(all_label)
        mapping[all_label] = storage.ALL_GROUP
        active_label = all_label
        for name in all_names:
            count = sum(name in row.get("groups", ()) for row in self.targets.values())
            label = f"{name} ({count})"
            options.append(label)
            mapping[label] = name
            if name == self.active_group:
                active_label = label
        ungrouped_count = sum(not row.get("groups") for row in self.targets.values())
        if ungrouped_count or self.active_group == storage.UNGROUPED_GROUP:
            ungrouped_label = f"{storage.UNGROUPED_GROUP} ({ungrouped_count})"
            options.append(ungrouped_label)
            mapping[ungrouped_label] = storage.UNGROUPED_GROUP
            if self.active_group == storage.UNGROUPED_GROUP:
                active_label = ungrouped_label
        self._group_display_map = mapping
        self.group_selector.configure(values=options)
        self.group_var.set(active_label)
        if self.active_group == storage.ALL_GROUP:
            self.group_monitor_hint.configure(text="")
        else:
            hidden = total - len(self.visible_items())
            hint = f"仅监控「{self.active_group}」分组"
            if hidden > 0:
                hint += f"（其余 {hidden} 台已暂停后台监控）"
            self.group_monitor_hint.configure(text=hint)

    def on_group_selected(self, event=None):
        chosen = self._group_display_map.get(self.group_var.get(), storage.ALL_GROUP)
        self.switch_group(chosen)

    def switch_group(self, group_name):
        if group_name not in storage.RESERVED_GROUPS and group_name not in self.all_group_names():
            group_name = storage.ALL_GROUP
        self.active_group = group_name
        for ident, row in self.targets.items():
            if self.is_in_active_group(row):
                if not row["paused"] and not row["in_flight"] and not row.get("exclusive_busy"):
                    row["due"] = 0
            else:
                row["due"] = float("inf")
        self.persist_groups()
        self.rebuild_table(keep_selection=True)

    def _insert_table_row(self, ident, row, index="end"):
        ip, port, _user = row["target"]
        address = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
        status_text = row.get("display_status") or ("已暂停" if row["paused"] else "等待连接")
        last_checked = row.get("last_checked", "—")
        self.table.insert("", index, iid=ident, values=(
            address,
            self.format_groups(row),
            status_text,
            "未知", "—", "—", "—", "—", "—",
            last_checked,
        ))

    def rebuild_table(self, keep_selection=True):
        previous_selection = list(self.table.selection()) if keep_selection else []
        self.table.delete(*self.table.get_children())
        visible = self.visible_items()
        visible_ids = [ident for ident, _ in visible]
        for ident, row in visible:
            self._insert_table_row(ident, row)
        retained = [ident for ident in previous_selection if ident in visible_ids]
        if retained:
            self.table.selection_set(retained)
            self.table.focus(retained[0])
        elif visible_ids:
            self.table.selection_set(visible_ids[0])
            self.table.focus(visible_ids[0])
        self.refresh_group_selector()
        self.render()

    def _refresh_entry_group_chips(self):
        for child in self.entry_group_chips.winfo_children():
            child.destroy()
        names = self.all_group_names()
        if not names:
            return
        ttk.Label(self.entry_group_chips, text="快速切换已有分组：", style="Summary.TLabel").pack(anchor="w", pady=(0, 4))
        chips_wrap = ttk.Frame(self.entry_group_chips)
        chips_wrap.pack(fill="x")
        current = set(storage.normalize_groups(self.groups_entry.get()))
        for idx, name in enumerate(names):
            var = tk.BooleanVar(value=name in current)

            def toggle(group_name=name, state_var=var):
                selected = storage.normalize_groups(self.groups_entry.get())
                if state_var.get():
                    if group_name not in selected:
                        selected.append(group_name)
                else:
                    selected = [item for item in selected if item != group_name]
                self.groups_entry.delete(0, tk.END)
                self.groups_entry.insert(0, ", ".join(selected))

            chk = ttk.Checkbutton(chips_wrap, text=name, variable=var, command=toggle)
            chk.grid(row=idx // 4, column=idx % 4, sticky="w", padx=(0, 10), pady=2)

    def set_groups_dialog(self):
        selected = self.table.selection()
        if not selected:
            messagebox.showinfo("选择机器", "请先选择一台或多台机器。")
            return
        dialog = self.make_dialog("设置所属分组", 580, 500, min_w=500, min_h=420)
        container = ttk.Frame(dialog, padding=16)
        container.pack(fill="both", expand=True)

        ttk.Label(container, text=f"已选机器 · {len(selected)} 台", font=("PingFang SC", 12, "bold")).pack(anchor="w")
        preview = ", ".join(f"{self.targets[ident]['target'][0]}:{self.targets[ident]['target'][1]}" for ident in selected[:5])
        if len(selected) > 5:
            preview += f" 等共 {len(selected)} 台"
        ttk.Label(container, text=preview, style="Summary.TLabel", wraplength=520).pack(anchor="w", pady=(2, 10))

        mode_var = tk.StringVar(value="replace" if len(selected) == 1 else "add")
        mode_frame = ttk.LabelFrame(container, text="应用方式", padding=8)
        mode_frame.pack(fill="x", pady=(0, 10))
        ttk.Radiobutton(mode_frame, text="设为勾选的分组（覆盖原分组）", variable=mode_var, value="replace").pack(anchor="w")
        ttk.Radiobutton(mode_frame, text="添加到勾选的分组（保留原有其他分组）", variable=mode_var, value="add").pack(anchor="w")
        ttk.Radiobutton(mode_frame, text="从勾选的分组中移除", variable=mode_var, value="remove").pack(anchor="w")

        add_frame = ttk.Frame(container)
        add_frame.pack(fill="x", pady=(0, 8))
        ttk.Label(add_frame, text="新建分组：").pack(side="left")
        new_group_var = tk.StringVar()
        new_group_entry = ttk.Entry(add_frame, textvariable=new_group_var)
        new_group_entry.pack(side="left", fill="x", expand=True, padx=(6, 6))

        bottom = ttk.Frame(container)
        bottom.pack(side="bottom", fill="x", pady=(10, 0))
        ttk.Button(bottom, text="取消", command=dialog.destroy).pack(side="right", padx=(8, 0))

        list_frame = ttk.LabelFrame(container, text="选择分组（每台机器可同时属于多个组）", padding=8)
        list_frame.pack(fill="both", expand=True)

        canvas = tk.Canvas(list_frame, bg="#f3f6fa", highlightthickness=0, height=150, yscrollincrement=20)
        scrollbar = ttk.Scrollbar(list_frame, orient="vertical", command=canvas.yview)
        checks_holder = ttk.Frame(canvas)
        checks_holder.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=checks_holder, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        group_vars = {}
        known_groups = list(self.all_group_names())

        def render_checks():
            for child in checks_holder.winfo_children():
                child.destroy()
            if not known_groups:
                ttk.Label(checks_holder, text="暂无自定义分组，可在上方输入新组名并点击「添加」。", style="Summary.TLabel").pack(anchor="w", pady=6)
                return
            for name in known_groups:
                if name not in group_vars:
                    member_count = sum(name in self.targets[ident].get("groups", ()) for ident in selected)
                    initial = (member_count == len(selected)) if len(selected) == 1 else False
                    group_vars[name] = tk.BooleanVar(value=initial)
                member_count = sum(name in self.targets[ident].get("groups", ()) for ident in selected)
                suffix = f"  （当前选中已有 {member_count}/{len(selected)} 台在此组）" if len(selected) > 1 and member_count else ""
                ttk.Checkbutton(checks_holder, text=name + suffix, variable=group_vars[name]).pack(anchor="w", pady=2)

        def create_inline_group(_event=None):
            raw = new_group_var.get().strip()
            if not raw:
                return
            if raw in storage.RESERVED_GROUPS:
                messagebox.showerror("分组名无效", f"「{raw}」为系统保留名称，请换一个名称。", parent=dialog)
                return
            added = storage.normalize_groups(raw)
            if not added:
                messagebox.showerror("分组名无效", "请输入有效的分组名称。", parent=dialog)
                return
            for name in added:
                if name not in known_groups:
                    known_groups.append(name)
                group_vars[name] = tk.BooleanVar(value=True)
            known_groups.sort(key=storage.group_sort_key)
            new_group_var.set("")
            render_checks()

        ttk.Button(add_frame, text="添加", command=create_inline_group).pack(side="right")
        new_group_entry.bind("<Return>", create_inline_group)
        render_checks()

        def apply_groups():
            if new_group_var.get().strip():
                create_inline_group()
            chosen = [name for name in known_groups if group_vars.get(name) and group_vars[name].get()]
            mode = mode_var.get()
            for name in known_groups:
                if name not in self.defined_groups:
                    self.defined_groups.append(name)
            for ident in selected:
                row = self.targets.get(ident)
                if row is None:
                    continue
                current = list(row.get("groups", ()))
                if mode == "replace":
                    updated = list(chosen)
                elif mode == "add":
                    updated = storage.normalize_groups(current + chosen)
                else:
                    remove_set = set(chosen)
                    updated = [g for g in current if g not in remove_set]
                row["groups"] = updated
                if self.is_in_active_group(row):
                    if not row["paused"] and not row["in_flight"] and not row.get("exclusive_busy"):
                        row["due"] = min(row.get("due", 0), 0)
                else:
                    row["due"] = float("inf")
            self.persist()
            self.persist_groups()
            self.rebuild_table(keep_selection=True)
            dialog.destroy()

        ttk.Button(bottom, text="保存分组", style="Primary.TButton", command=apply_groups).pack(side="right")
        dialog.bind("<Escape>", lambda _e: dialog.destroy())
        self.show_dialog(dialog, 580, 500)

    def manage_groups_dialog(self):
        dialog = self.make_dialog("管理分组", 520, 460, min_w=460, min_h=380)
        container = ttk.Frame(dialog, padding=16)
        container.pack(fill="both", expand=True)

        ttk.Label(container, text="自定义分组管理", font=("PingFang SC", 12, "bold")).pack(anchor="w")
        ttk.Label(container, text="每台机器可属于多个分组；主页切换分组时仅监控当前分组内的机器。", style="Summary.TLabel").pack(anchor="w", pady=(2, 10))

        create_row = ttk.Frame(container)
        create_row.pack(fill="x", pady=(0, 10))
        ttk.Label(create_row, text="新建分组：").pack(side="left")
        name_var = tk.StringVar()
        name_entry = ttk.Entry(create_row, textvariable=name_var)
        name_entry.pack(side="left", fill="x", expand=True, padx=(6, 6))

        bottom = ttk.Frame(container)
        bottom.pack(side="bottom", fill="x", pady=(10, 0))
        ttk.Button(bottom, text="关闭", command=dialog.destroy).pack(side="right")

        action_row = ttk.Frame(container)
        action_row.pack(side="bottom", fill="x", pady=(8, 0))

        list_wrap = ttk.Frame(container)
        list_wrap.pack(fill="both", expand=True)
        listbox = tk.Listbox(list_wrap, font=("PingFang SC", 10), activestyle="none",
                             selectbackground="#dbeafe", selectforeground="#153f75", relief="solid", borderwidth=1)
        scroll = ttk.Scrollbar(list_wrap, orient="vertical", command=listbox.yview)
        listbox.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        listbox.pack(side="left", fill="both", expand=True)

        displayed_groups = []

        def refresh_list():
            displayed_groups[:] = self.all_group_names()
            listbox.delete(0, tk.END)
            for name in displayed_groups:
                count = sum(name in row.get("groups", ()) for row in self.targets.values())
                marker = "  [当前监控]" if name == self.active_group else ""
                listbox.insert(tk.END, f"{name}  （{count} 台机器）{marker}")

        def add_group(_event=None):
            raw = name_var.get().strip()
            if not raw:
                return
            if raw in storage.RESERVED_GROUPS:
                messagebox.showerror("分组名无效", f"「{raw}」为系统保留名称。", parent=dialog)
                return
            names = storage.normalize_groups(raw)
            if not names:
                messagebox.showerror("分组名无效", "请输入有效的分组名称。", parent=dialog)
                return
            for name in names:
                if name not in self.defined_groups:
                    self.defined_groups.append(name)
            name_var.set("")
            self.persist_groups()
            self.refresh_group_selector()
            refresh_list()

        def rename_group():
            sel = listbox.curselection()
            if not sel:
                messagebox.showinfo("选择分组", "请先在列表中选择一个分组。", parent=dialog)
                return
            old_name = displayed_groups[sel[0]]
            new_raw = name_var.get().strip()
            if not new_raw:
                name_var.set(old_name)
                name_entry.focus_set()
                name_entry.select_range(0, tk.END)
                messagebox.showinfo("输入新名称", "请在上方「新建分组」输入框修改为新名称后，再点击「重命名」。", parent=dialog)
                return
            if new_raw in storage.RESERVED_GROUPS:
                messagebox.showerror("名称无效", f"「{new_raw}」为系统保留名称。", parent=dialog)
                return
            parsed = storage.normalize_groups(new_raw)
            if len(parsed) != 1:
                messagebox.showerror("名称无效", "重命名仅支持单个分组名，且不能包含逗号等分隔符。", parent=dialog)
                return
            new_name = parsed[0]
            if new_name == old_name:
                return
            if new_name in self.all_group_names():
                messagebox.showerror("名称已存在", f"分组「{new_name}」已存在。", parent=dialog)
                return
            self.defined_groups = [new_name if g == old_name else g for g in self.defined_groups]
            for row in self.targets.values():
                if old_name in row.get("groups", ()):
                    row["groups"] = storage.normalize_groups([new_name if g == old_name else g for g in row["groups"]])
            if self.active_group == old_name:
                self.active_group = new_name
            name_var.set("")
            self.persist()
            self.persist_groups()
            self.rebuild_table(keep_selection=True)
            refresh_list()

        def delete_group():
            sel = listbox.curselection()
            if not sel:
                messagebox.showinfo("选择分组", "请先在列表中选择一个分组。", parent=dialog)
                return
            target_name = displayed_groups[sel[0]]
            if not messagebox.askyesno("删除分组", f"删除分组「{target_name}」？\n仅移除该分组标签，不会删除机器本身。", parent=dialog):
                return
            self.defined_groups = [g for g in self.defined_groups if g != target_name]
            for row in self.targets.values():
                if target_name in row.get("groups", ()):
                    row["groups"] = [g for g in row["groups"] if g != target_name]
            if self.active_group == target_name:
                self.active_group = storage.ALL_GROUP
                for row in self.targets.values():
                    if not row["paused"] and not row["in_flight"] and not row.get("exclusive_busy"):
                        row["due"] = 0
            self.persist()
            self.persist_groups()
            self.rebuild_table(keep_selection=True)
            refresh_list()

        ttk.Button(create_row, text="新建", style="Primary.TButton", command=add_group).pack(side="right")
        name_entry.bind("<Return>", add_group)
        ttk.Button(action_row, text="重命名选中分组", command=rename_group).pack(side="left")
        ttk.Button(action_row, text="删除选中分组", command=delete_group).pack(side="left", padx=(8, 0))
        refresh_list()
        dialog.bind("<Escape>", lambda _e: dialog.destroy())
        self.show_dialog(dialog, 520, 460)

    def reconnect_selected(self):
        selected = self.table.selection()
        if not selected:
            messagebox.showinfo("选择机器", "请先选择一台或多台机器。")
            return
        triggered = 0
        busy_skipped = 0
        for ident in selected:
            row = self.targets.get(ident)
            if row is None:
                continue
            if row.get("exclusive_busy"):
                busy_skipped += 1
                continue
            # Supersede any slow or hung in-flight probe so reconnect reacts immediately.
            row["generation"] = row.get("generation", 0) + 1
            row["in_flight"] = False
            row["paused"] = False
            row["single_retry"] = True
            row["npu_timeouts"] = 0
            row["ssh_key_rejected"] = False
            row["key_status_note"] = ""
            row["due"] = 0
            row["connection_status"] = "正在重新连接（单次）"
            row["resource_status"] = "正在发起单次重新连接…"
            row["display_status"] = "正在重连"
            if self.table.exists(ident):
                self.table.set(ident, "连接状态", "正在重连")
            triggered += 1
        if triggered:
            self.persist()
            self.refresh_overview()
            self.render()
            self.root.update_idletasks()

    def confirm_remove(self):
        selected = self.table.selection()
        count = len(selected)
        if not count:
            return
        prompt = f"移除选中的 {count} 台机器及本地保存的连接信息？"
        if messagebox.askyesno("移除机器", prompt):
            self.remove()

    def row_ssh_key_path(self, row, require_exists=False):
        if require_exists:
            return ssh_auth.preferred_auth_key_path(row)
        configured = str((row or {}).get("ssh_key_path") or "").strip()
        return configured or None

    def _format_ssh_command(self, target, key_path=None):
        ip, port, user = target
        parts = ["ssh"]
        if key_path:
            parts.extend(["-i", f'"{key_path}"'])
        if port != 22:
            parts.extend(["-p", str(port)])
        parts.append(f"{user}@{ip}")
        return " ".join(parts)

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

        def _sync_hscroll(first, last):
            horizontal.set(first, last)
            if float(first) <= 0.0 and float(last) >= 1.0:
                if horizontal.winfo_manager():
                    horizontal.pack_forget()
            elif not horizontal.winfo_manager():
                horizontal.pack(side="bottom", fill="x", before=table)

        table.configure(xscrollcommand=_sync_hscroll)
        table.pack(fill="both", expand=True)
        table.tag_configure("busy", foreground="#c2410c", background="#fff7ed", font=("PingFang SC", 10, "bold"))
        table.tag_configure("error", foreground="#b91c1c", background="#fef2f2", font=("PingFang SC", 10, "bold"))
        table.tag_configure("ok", foreground="#147861")
        table.tag_configure("unknown", foreground="#5b6b7d")
        return table

    def open_details(self, event=None):
        if self.table.selection():
            self.render()
            self.detail_tabs.focus_set()

    def refresh_overview(self):
        visible = self.visible_items()
        visible_rows = [row for _, row in visible]
        online = sum(row.get("connection_status") == "连接成功" for row in visible_rows)
        known = [row for row in visible_rows if (row.get("resources") or {}).get("devices")]
        busy = sum(summarize(row["resources"])[0].startswith(("有进程占用", "有负载")) for row in known)
        abnormal = 0
        for ident, row in visible:
            values, tag = self.row_status_summary(row)
            if tag == "error":
                abnormal += 1
            if not self.table.exists(ident):
                continue
            self.table.set(ident, "分组", self.format_groups(row))
            for column, value in zip(("占用状态", "占用 NPU", "负载未归属", "平均利用率", "显存 GiB", "进程数"), values):
                self.table.set(ident, column, value)
            self.table.item(ident, tags=(tag,))
        if self.active_group == storage.ALL_GROUP:
            prefix = f"机器 {len(visible_rows)} 台"
        else:
            prefix = f"分组「{self.active_group}」 {len(visible_rows)} / {len(self.targets)} 台"
        summary = f"{prefix}    ·    已连接 {online} 台    ·    有占用或负载 {busy} 台    ·    占用未知 {len(visible_rows) - len(known)} 台"
        if abnormal:
            summary += f"    ·    采集异常 {abnormal} 台"
        self.summary.configure(text=summary)

    def set_text(self, widget, value):
        widget.configure(state="normal")
        widget.delete("1.0", tk.END)
        widget.insert("1.0", value)
        widget.configure(state="disabled")

    def render(self, event=None):
        previous_machine = getattr(self, "active_machine", None)
        selected_process = self.process_table.selection()
        previous_pid = self.process_table.set(selected_process[0], "PID") if selected_process else None
        for table in (self.device_table, self.process_table):
            table.delete(*table.get_children())
        self.set_text(self.process_details, "")
        self.set_text(self.raw_text, "")
        selected = self.table.selection()
        names = [self.table.set(ident, "地址") for ident in selected]
        self.selected_label.configure(
            text=f"已选 {len(names)} 台（右键操作）" if names else "右键选中行操作"
        )
        for button in self.single_buttons:
            target_state = "normal" if len(names) == 1 else "disabled"
            if str(button.cget("state")) != target_state:
                button.configure(state=target_state)
        self.refresh_overview()
        if not selected:
            self.active_machine = None
            self.hide_process_details(clear_selection=False)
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
        matched_proc = False
        if active == previous_machine and previous_pid:
            for index, process in enumerate(processes):
                if str(process["pid"]) == previous_pid:
                    self.process_table.selection_set(str(index))
                    self.show_process()
                    matched_proc = True
                    break
        if not matched_proc:
            self.hide_process_details(clear_selection=False)

    def _on_process_table_click(self, event):
        if self.process_table.identify_region(event.x, event.y) == "nothing" or not self.process_table.identify_row(event.y):
            self.hide_process_details()

    def hide_process_details(self, clear_selection=True):
        if clear_selection and self.process_table.selection():
            self.process_table.selection_remove(*self.process_table.selection())
        if self._process_details_visible:
            self.process_details_card.pack_forget()
            self._process_details_visible = False

    def show_process(self, event=None):
        machine = self.table.selection()
        selected = self.process_table.selection()
        if not (machine and selected):
            self.hide_process_details(clear_selection=False)
            return
        processes = (self.targets.get(self.active_machine) or {}).get("resources", {}).get("processes", [])
        idx = int(selected[0])
        if not 0 <= idx < len(processes):
            self.hide_process_details(clear_selection=False)
            return
        process = processes[idx]
        self.process_details_title.configure(text=npu.format_process_detail_header(process))
        rows = npu.format_process_detail_rows(process)
        line_count = 0
        self.process_details.configure(state="normal")
        self.process_details.delete("1.0", tk.END)
        for row_idx, (label, value, style) in enumerate(rows):
            if row_idx > 0:
                self.process_details.insert("end", "\n")
            val_lines = value.splitlines() or ["—"]
            self.process_details.insert("end", f"{label}\t", "lbl")
            self.process_details.insert("end", val_lines[0], style)
            line_count += 1
            for extra in val_lines[1:]:
                self.process_details.insert("end", "\n" + extra, "cont")
                line_count += 1
        self.process_details.configure(height=min(max(line_count, 2), 6), state="disabled")
        if not self._process_details_visible:
            self.process_details_card.pack(side="bottom", fill="x", pady=(6, 0), before=self.process_table_container)
            self._process_details_visible = True

    def persist(self):
        try:
            ordered = sorted(self.targets.values(), key=self.target_sort_key)
            storage.save(ordered)
            storage.save_groups(self.all_group_names(), self.active_group)
        except Exception as exc:
            messagebox.showerror("保存失败", f"本次修改尚未保存到磁盘。\n{exc}")

    def insert(self, row):
        self.sequence += 1
        ident = str(self.sequence)
        row.setdefault("failures", 0)
        row.setdefault("paused", False)
        row.setdefault("exclusive", None)
        row["ssh_key_path"] = str(row.get("ssh_key_path") or "").strip()
        row["auto_push_ssh_key"] = (
            bool(row.get("auto_push_ssh_key", False))
            if (row["ssh_key_path"] and not row.get("exclusive"))
            else False
        )
        row["ssh_key_rejected"] = False
        row.setdefault("key_status_note", "")
        row.setdefault("last_auth_method", "")
        row["groups"] = storage.normalize_groups(row.get("groups"))
        for g in row["groups"]:
            if g not in self.defined_groups:
                self.defined_groups.append(g)
        row["exclusive_busy"] = False
        row["generation"] = 0
        row["in_flight"] = False
        row.setdefault("last_checked", "—")
        row["proc_password_blocked"] = threading.Event()
        if row.get("proc_password_failed", False):
            row["proc_password_blocked"].set()
        if row["paused"]:
            row["due"] = float("inf")
            row["connection_status"] = "已暂停，请编辑连接并保存重连"
            row["display_status"] = "已暂停"
        else:
            row.setdefault("display_status", "等待连接")
        if not self.is_in_active_group(row):
            row["due"] = float("inf")
        self.targets[ident] = row
        if self.is_in_active_group(row):
            visible_ids = [item_id for item_id, _ in self.visible_items()]
            self._insert_table_row(ident, row, index=visible_ids.index(ident))
            if not self.table.selection():
                self.table.selection_set(ident)
        self.refresh_group_selector()
        self.render()

    NO_SSH_KEY_LABEL = "（不使用，仅密码登录）"

    def _refresh_entry_ssh_key_options(self, current_path=""):
        mapping = {self.NO_SSH_KEY_LABEL: ""}
        options = [self.NO_SSH_KEY_LABEL]
        selected_label = self.NO_SSH_KEY_LABEL
        cleaned_current = str(current_path or "").strip()
        norm_current = os.path.normcase(os.path.abspath(cleaned_current)) if cleaned_current else ""

        for item in ssh_keys.list_local_keys():
            priv = item.get("private_key_path")
            if not priv:
                continue
            status = "带口令" if item.get("encrypted") else "可用"
            label = f"{item['name']}  ({status})  —  {priv}"
            mapping[label] = priv
            options.append(label)
            if norm_current and os.path.normcase(os.path.abspath(priv)) == norm_current:
                selected_label = label

        if cleaned_current and selected_label == self.NO_SSH_KEY_LABEL:
            options.append(cleaned_current)
            selected_label = cleaned_current

        self._entry_key_display_map = mapping
        self.ssh_key_combo.configure(values=options)
        self.ssh_key_var.set(selected_label)

    def _resolve_entry_ssh_key_path(self):
        raw = (self.ssh_key_var.get() or "").strip()
        if not raw or raw == self.NO_SSH_KEY_LABEL:
            return ""
        if raw in self._entry_key_display_map:
            return self._entry_key_display_map[raw]
        return raw

    def _browse_entry_ssh_key(self):
        initial_dir = str(ssh_keys.default_ssh_dir()) if ssh_keys.default_ssh_dir().is_dir() else str(Path.home())
        chosen = filedialog.askopenfilename(
            parent=self.entry_window,
            title="选择本地 SSH 私钥文件",
            initialdir=initial_dir,
        )
        if not chosen:
            return
        check = ssh_keys.validate_private_key_file(chosen)
        if not check.get("ok"):
            messagebox.showerror("私钥不可用", check.get("error", "无法加载所选私钥"), parent=self.entry_window)
            return
        self.ssh_key_var.set(chosen)
        self.entry_key_status.configure(
            text=f"已选择私钥（{check['key_type']} {check['fingerprint'][:22]}…）",
            foreground="#147861",
        )

    def new_machine(self):
        self.editing = None
        for entry, value in zip(self.fields, ("", "22", "root", "")):
            entry.delete(0, tk.END)
            entry.insert(0, value)
        self._entry_is_locked = False
        self._entry_last_resolved_key = ""
        self._entry_suppress_auto_check = True
        try:
            self._refresh_entry_ssh_key_options("")
            self.auto_push_key_var.set(False)
        finally:
            self._entry_suppress_auto_check = False
        self.entry_key_status.configure(
            text="可选用已授权的本地私钥，留空使用密码",
            foreground="#526b85",
        )
        self.groups_entry.delete(0, tk.END)
        if self.active_group not in storage.RESERVED_GROUPS:
            self.groups_entry.insert(0, self.active_group)
        self.edit_lock_hint.configure(text="")
        self._refresh_entry_group_chips()
        self.center_window(self.entry_window, 560, 500, parent=self.root, fit_content=True)
        self.entry_window.deiconify()
        self.entry_window.lift()
        self.fields[0].focus_set()

    def edit(self):
        if len(self.table.selection()) != 1:
            messagebox.showinfo("选择一台机器", "请在概览中选择一台机器进行编辑。")
            return
        self.editing = self.table.selection()[0]
        row = self.targets[self.editing]
        for field, value in zip(self.fields, (*row["target"], row["password"])):
            field.delete(0, tk.END)
            field.insert(0, value)
        self._entry_is_locked = bool(row.get("exclusive"))
        self._entry_suppress_auto_check = True
        try:
            self._refresh_entry_ssh_key_options(row.get("ssh_key_path", ""))
        finally:
            self._entry_suppress_auto_check = False
        self.entry_key_status.configure(
            text="可选用已授权的本地私钥，留空使用密码",
            foreground="#526b85",
        )
        self.groups_entry.delete(0, tk.END)
        self.groups_entry.insert(0, ", ".join(row.get("groups", ())))
        self._refresh_entry_group_chips()
        self.center_window(self.entry_window, 560, 500, parent=self.root, fit_content=True)
        self.entry_window.deiconify()
        self.entry_window.lift()
        self.fields[0].focus_set()

    def details(self):
        if not self.table.selection():
            return
        row = self.targets[self.table.selection()[0]]
        lines = [row.get("connection_status", "等待连接")]
        auth_method = row.get("last_auth_method")
        if auth_method == "publickey":
            lines.append("\n最近登录认证：SSH 私钥免密登录")
        elif auth_method == "password":
            lines.append("\n最近登录认证：密码登录")
        cfg_key = row.get("ssh_key_path", "")
        if cfg_key:
            exists_note = "" if os.path.isfile(cfg_key) else "（文件不存在，当前回退密码登录）"
            lines.append(f"配置私钥：{cfg_key}{exists_note}")
            if row.get("key_status_note"):
                lines.append(f"公钥状态：{row['key_status_note']}")
            elif row.get("ssh_key_rejected"):
                lines.append("公钥状态：远端未接受该私钥，已回退密码登录")
        else:
            lines.append("认证配置：仅密码登录（未绑定本地私钥）")
        lines.append(f"登录命令：{self._format_ssh_command(row['target'], self.row_ssh_key_path(row, require_exists=True))}")
        messagebox.showinfo("连接诊断", "\n".join(lines))

    def add(self):
        ip, port, user, password = [e.get() for e in self.fields]
        try:
            ip = str(ipaddress.ip_address(ip.strip()))
            port = int(port)
            if not 1 <= port <= 65535 or not user.strip() or not password:
                raise ValueError
        except ValueError:
            messagebox.showerror("输入有误", "请填写有效 IP、端口（1–65535）、用户名和密码。", parent=self.entry_window)
            return
        ssh_key_path = self._resolve_entry_ssh_key_path()
        if ssh_key_path:
            check = ssh_keys.validate_private_key_file(ssh_key_path)
            if not check.get("ok"):
                messagebox.showerror("SSH 私钥不可用", check.get("error", "私钥文件无效"), parent=self.entry_window)
                return
        groups = storage.normalize_groups(self.groups_entry.get())
        target = (ip, port, user.strip())
        existing = next((ident for ident, row in self.targets.items()
                         if row["target"] == target), None)
        ident = self.editing or existing
        if existing and existing != ident:
            messagebox.showerror("机器已存在", "请编辑已有的机器记录。", parent=self.entry_window)
            return
        key = None
        preserved_exclusive = None
        if ident in self.targets:
            old = self.targets.pop(ident)
            if old["target"][:2] == target[:2]:
                key = old["key"]
            if self.table.exists(ident):
                self.table.delete(ident)
        self.editing = None
        self.fields[3].delete(0, tk.END)
        auto_push_ssh_key = bool(ssh_key_path and self.auto_push_key_var.get() and not preserved_exclusive)
        self.insert(dict(
            target=target,
            password=password,
            key=key,
            due=0,
            exclusive=preserved_exclusive,
            groups=groups,
            ssh_key_path=ssh_key_path,
            auto_push_ssh_key=auto_push_ssh_key,
        ))
        self.persist()
        self.entry_window.withdraw()

    def remove(self):
        for ident in self.table.selection():
            self.targets.pop(ident, None)
            if self.table.exists(ident):
                self.table.delete(ident)
            if self.editing == ident:
                self.editing = None
        self.persist()
        self.refresh_group_selector()
        self.render()

    def probe(self, ident, target, password, known, elevation=None, generation=None):
        ip, port, user = target
        status, key, pause = "连接成功", None, False
        resources, resource_status = None, "等待采集"
        probe_row = dict(elevation) if elevation is not None else None
        was_key_rejected = bool((elevation or {}).get("ssh_key_rejected"))
        probe_meta = {}
        try:
            with socket.create_connection((ip, port), timeout=8) as sock:
                with paramiko.Transport(sock) as transport:
                    ssh_auth.start_ssh_client(transport)
                    actual = transport.get_remote_server_key()
                    if known is None:
                        status, key = "等待确认主机指纹", fingerprint(actual)
                    elif fingerprint(actual) != known:
                        status, pause = "连接失败：主机指纹已改变", True
                    else:
                        auth_method = ssh_auth.authenticate_transport(transport, user, password, row=probe_row)
                        if not transport.is_authenticated():
                            status, pause = "连接失败：需要额外认证", False
                        else:
                            probe_meta["auth_method"] = auth_method
                            if probe_row is not None and not probe_row.get("exclusive"):
                                if auth_method == "publickey":
                                    probe_meta["ssh_key_rejected"] = False
                                    probe_meta["key_status_note"] = ""
                                elif probe_row.get("ssh_key_rejected") and not was_key_rejected:
                                    probe_meta["ssh_key_rejected"] = True
                                    probe_meta["key_status_note"] = (
                                        "远端未接受所选私钥（可能尚未推送或 sshd 禁止公钥登录），已回退密码登录"
                                    )
                            try:
                                resources = npu.collect(transport, elevation=probe_row)
                                resource_status = resources["warning"] or f"采集成功 · {len(resources['devices'])} 个设备单元 · {len(resources['processes'])} 条占用记录"
                            except npu.SudoError as exc:
                                resource_status = f"NPU 采集权限不足（SSH 已连接）：{exc}"
                            except TimeoutError as exc:
                                resource_status = f"NPU 采集超时（SSH 已连接）：{exc}"
                            except Exception as exc:
                                resource_status = f"NPU 采集失败（SSH 已连接）：{exc}"
        except paramiko.BadAuthenticationType as exc:
            status, pause = "认证失败：服务器不支持密码登录，允许方式 " + ", ".join(exc.allowed_types), False
        except paramiko.AuthenticationException as exc:
            if ssh_auth._is_auth_timeout_error(exc):
                status, pause = "连接超时：SSH 认证响应超时（服务器高负载或 PAM 响应缓慢，非密码错误）", False
            else:
                status, pause = "认证失败：用户名或密码错误，或服务器禁止该账户登录（服务器未提供具体原因）", False
        except ConnectionRefusedError:
            status = "连接失败：端口拒绝连接，请检查 SSH 服务及端口"
        except TimeoutError as exc:
            msg = str(exc).strip()
            status = f"连接超时：{msg}" if msg.startswith("SSH ") else "连接超时：请检查 IP、网络、防火墙及服务器响应"
        except OSError as exc:
            status = f"网络连接失败：{exc}"
        except EOFError as exc:
            msg = str(exc).strip()
            status = f"连接中断：{msg}" if msg.startswith("SSH ") else "连接中断：服务器提前关闭了连接"
        except paramiko.SSHException as exc:
            msg = str(exc)
            low = msg.lower()
            if "banner" in low or "timeout" in low:
                status = f"连接超时：SSH 握手或协议响应超时（服务器高负载或连接拥堵）：{msg}"
            elif "no existing session" in low:
                status = "连接中断：SSH 握手未完成或服务端提前断开连接（服务器高负载或 sshd 并发受限）"
            else:
                status = f"SSH 协议或握手失败：{msg}"
        except Exception as exc:
            status, pause = f"检测失败：{type(exc).__name__}", False
        finally:
            if probe_meta:
                self.events.put((ident, status, key, pause, resources, resource_status, generation, probe_meta))
            elif generation is None:
                self.events.put((ident, status, key, pause, resources, resource_status))
            else:
                self.events.put((ident, status, key, pause, resources, resource_status, generation))

    def tick(self):
        updated_ids = set()
        while not self.events.empty():
            event = self.events.get_nowait()
            ident, status, key, pause, resources, resource_status = event[:6]
            generation = event[6] if len(event) > 6 else None
            probe_meta = event[7] if len(event) > 7 else None
            row = self.targets.get(ident)
            if row is None:
                continue
            if generation is not None and generation != row.get("generation", 0):
                continue
            row["in_flight"] = False
            single_retry = row.pop("single_retry", False)
            meta_persisted = False
            if probe_meta:
                if probe_meta.get("auto_push_done") and row.get("auto_push_ssh_key"):
                    row["auto_push_ssh_key"] = False
                    meta_persisted = True
                if "ssh_key_rejected" in probe_meta:
                    row["ssh_key_rejected"] = bool(probe_meta["ssh_key_rejected"])
                if "key_status_note" in probe_meta:
                    row["key_status_note"] = probe_meta["key_status_note"]
                if "auth_method" in probe_meta:
                    row["last_auth_method"] = probe_meta["auth_method"]
            if row.get("proc_password_failed", False) != row["proc_password_blocked"].is_set():
                row["proc_password_failed"] = row["proc_password_blocked"].is_set()
                meta_persisted = True
            if meta_persisted:
                self.persist()
            previous = (row["failures"], row["paused"])
            in_group = self.is_in_active_group(row)
            due = time.monotonic() + 10
            if key:
                if not in_group:
                    row["due"] = float("inf")
                    continue
                ip, port, _user = row["target"]
                address = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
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
            row["display_status"] = display_status
            if status == "连接成功" and resources is not None:
                row["npu_timeouts"] = 0
                row["resources"] = resources
                row["resource_status"] = resource_status
            elif status == "连接成功" and resources is None and resource_status.startswith("NPU 采集超时"):
                row["npu_timeouts"] = row.get("npu_timeouts", 0) + 1
                if row.get("resources") and row["npu_timeouts"] <= 2:
                    row["resource_status"] = f"本次采集超时（第 {row['npu_timeouts']} 次，已保留上次数据，稍后自动重试）：{resource_status}"
                else:
                    row["resources"] = None
                    row["resource_status"] = resource_status
            else:
                row["npu_timeouts"] = 0
                row["resources"] = resources
                row["resource_status"] = resource_status if status == "连接成功" else status
            row["due"] = float("inf") if (pause or not in_group) else due
            now_text = datetime.now().strftime("%H:%M:%S")
            row["last_checked"] = now_text
            if self.table.exists(ident):
                self.table.set(ident, "连接状态", display_status)
                self.table.set(ident, "最近检测", now_text)
            updated_ids.add(ident)
        if updated_ids:
            self.refresh_overview()
            selected = self.table.selection()
            active = getattr(self, "active_machine", None)
            if selected and (active in updated_ids or (active not in selected and any(i in updated_ids for i in selected))):
                self.render()
        for ident, row in self.targets.items():
            if (self.is_in_active_group(row) and not row["paused"]
                    and not row["in_flight"] and not row.get("exclusive_busy")
                    and row["due"] <= time.monotonic()):
                row["due"] = float("inf")
                row["in_flight"] = True
                if not row.get("single_retry") and (not row["key"] or row.get("last_checked", "—") == "—"):
                    row["display_status"] = "正在连接"
                    if self.table.exists(ident):
                        self.table.set(ident, "连接状态", "正在连接")
                threading.Thread(target=self.probe, daemon=True, args=(
                    ident, row["target"], row["password"], row["key"], dict(row), row.get("generation", 0)
                )).start()
        self.root.after(200, self.tick)


if __name__ == "__main__":
    mutex_handle = acquire_single_instance_lock()
    if mutex_handle is False:
        temp_root = tk.Tk()
        temp_root.withdraw()
        messagebox.showwarning(
            "程序已在运行",
            "Ascend 机器监控已在运行中。\n\n为防止多开窗口互相覆盖加密配置，请切换到已打开的窗口使用。",
            parent=temp_root,
        )
        temp_root.destroy()
    else:
        try:
            window = tk.Tk()
            Monitor(window)
            if "--smoke-test" in __import__("sys").argv:
                window.update_idletasks()
                window.destroy()
                print("GUI_READY")
            else:
                window.mainloop()
        finally:
            release_single_instance_lock(mutex_handle)
