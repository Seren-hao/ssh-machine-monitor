import base64
import hashlib
import ipaddress
import queue
import socket
import threading
import time
import tkinter as tk
from datetime import datetime
from tkinter import messagebox, ttk

import paramiko
import storage
import npu
import actions
from overview import summarize


def fingerprint(key):
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


class Monitor:
    def __init__(self, root):
        self.root = root
        root.title("Ascend 机器监控 v0.8.0")
        root.geometry("1280x840")
        root.minsize(1000, 680)
        root.configure(bg="#f3f6fa")
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure(".", font=("Microsoft YaHei UI", 10))
        style.configure("TFrame", background="#f3f6fa")
        style.configure("TLabel", background="#f3f6fa", foreground="#24354b")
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
        self.operation_menu = ttk.Menubutton(toolbar, text="对选中机器操作 ▾", state="disabled")
        menu = tk.Menu(self.operation_menu, tearoff=False)
        menu.add_command(label="发送 wall 通知…", command=lambda: self.batch_dialog("wall"))
        menu.add_command(label="释放 host 页缓存…", command=lambda: self.batch_dialog("cache"))
        menu.add_separator()
        menu.add_command(label="结束 NPU 占用进程…", command=lambda: self.batch_dialog("kill"))
        menu.add_separator()
        menu.add_command(label="移除机器…", command=self.confirm_remove)
        self.operation_menu.configure(menu=menu)
        self.operation_menu.pack(side="right", padx=6)
        self.action_busy = False
        panes = ttk.Panedwindow(frame, orient="vertical")
        panes.pack(fill="both", expand=True)
        fleet = ttk.Frame(panes)
        detail = ttk.Frame(panes, padding=(0, 14, 0, 0))
        panes.add(fleet, weight=1)
        panes.add(detail, weight=1)
        self.table = self.make_table(fleet,
            ("地址", "连接状态", "占用状态", "占用 NPU", "负载未归属", "平均利用率", "显存 GiB", "进程数", "最近检测"),
            (175, 90, 135, 85, 90, 90, 145, 60, 100), 5, expand=True)
        self.table.configure(selectmode="extended")
        self.table.bind("<<TreeviewSelect>>", self.render)
        self.table.bind("<Double-1>", self.open_details)
        self.table.bind("<Control-a>", self.select_all)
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
        ttk.Label(frame, text="自动刷新 · 每轮结束后 10 秒    ｜    Ctrl / Shift 多选，Ctrl+A 全选    ｜    拖动中间分隔线调整详情区域",
                  style="Summary.TLabel").pack(anchor="w", pady=(10, 0))
        self.entry_window = tk.Toplevel(root)
        self.entry_window.withdraw()
        self.entry_window.title("机器连接")
        self.entry_window.geometry("540x510")
        self.entry_window.resizable(False, False)
        self.entry_window.transient(root)
        self.entry_window.protocol("WM_DELETE_WINDOW", self.entry_window.withdraw)
        form = ttk.Frame(self.entry_window, padding=24)
        form.pack(fill="both", expand=True)
        self.fields = []
        for i, (label, value) in enumerate([("机器 IP", ""), ("SSH 端口", "22"), ("用户名", "root"), ("密码", "")]):
            ttk.Label(form, text=label).grid(row=i, column=0, sticky="w", padx=(0, 14), pady=10)
            entry = ttk.Entry(form, width=26, show="*" if i == 3 else "")
            entry.insert(0, value)
            entry.grid(row=i, column=1, sticky="ew", pady=10)
            self.fields.append(entry)
        ttk.Label(form, text="sudo 提权").grid(row=4, column=0, sticky="w", pady=10)
        self.sudo_mode = ttk.Combobox(form, values=("关闭", "免密", "密码"), state="readonly", width=24)
        self.sudo_mode.set("关闭")
        self.sudo_mode.grid(row=4, column=1)
        ttk.Label(form, text="sudo 密码").grid(row=5, column=0, sticky="w", pady=10)
        self.sudo_password = ttk.Entry(form, width=26, show="*")
        self.sudo_password.grid(row=5, column=1)
        ttk.Label(form, text="密码模式留空时使用 SSH 登录密码", style="Summary.TLabel").grid(row=6, columnspan=2)
        ttk.Button(form, text="保存并连接", style="Primary.TButton", command=self.add).grid(row=7, column=1, sticky="ew", pady=18)
        ttk.Label(form, text="密码使用当前 Windows 账户加密保存", style="Summary.TLabel").grid(row=8, columnspan=2)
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

    def select_all(self, event=None):
        self.table.selection_set(self.table.get_children())
        return "break"

    def confirm_remove(self):
        count = len(self.table.selection())
        if count and messagebox.askyesno("移除机器", f"移除选中的 {count} 台机器及本地保存的连接信息？"):
            self.remove()

    def batch_dialog(self, kind):
        selected = self.table.selection()
        if not selected:
            messagebox.showinfo("选择机器", "请先选择一台或多台机器。")
            return
        if self.action_busy:
            messagebox.showinfo("操作进行中", "请等待当前批量操作结束。")
            return
        rows = [dict(self.targets[ident]) for ident in selected]
        dialog = tk.Toplevel(self.root)
        dialog.title({"wall": "发送通知", "cache": "释放 host 页缓存", "kill": "结束 NPU 进程"}[kind])
        dialog.geometry("800x640")
        dialog.minsize(760, 600)
        dialog.transient(self.root)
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
        result = tk.Text(dialog, height=6, wrap="word", state="disabled")
        result.pack(fill="both", padx=16, pady=8)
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
            dialog.protocol("WM_DELETE_WINDOW", lambda: None)
            threading.Thread(target=worker, args=(jobs,), daemon=True).start()
            poll()

        button = ttk.Button(dialog, text="确认发送" if kind == "wall" else "确认执行", command=submit)
        button.pack(pady=8)

    def make_table(self, parent, columns, widths, height, expand=False):
        container = ttk.Frame(parent)
        container.pack(fill="both", expand=expand)
        table = ttk.Treeview(container, columns=columns, show="headings", height=height, selectmode="browse")
        for name, width in zip(columns, widths):
            table.heading(name, text=name)
            table.column(name, width=width, minwidth=45)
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
        self.summary.configure(text=f"机器 {len(self.targets)} 台    ·    已连接 {online} 台    ·    有占用或负载 {busy} 台    ·    占用未知 {len(self.targets) - len(known)} 台")
        for ident, row in self.targets.items():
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
        row["in_flight"] = False
        if row["paused"]:
            row["due"] = float("inf")
            row["connection_status"] = "已暂停，请编辑连接并保存重连"
        self.targets[ident] = row
        ip, port, user = row["target"]
        address = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
        self.table.insert("", "end", iid=ident, values=(address, "等待连接", "未知", "—", "—", "—", "—", "—", "—"))
        if row["paused"]:
            self.table.set(ident, "连接状态", "已暂停")
        if not self.table.selection():
            self.table.selection_set(ident)
        self.refresh_overview()

    def new_machine(self):
        self.editing = None
        self.sudo_mode.set("关闭")
        self.sudo_password.delete(0, tk.END)
        for entry, value in zip(self.fields, ("", "22", "root", "")):
            entry.delete(0, tk.END)
            entry.insert(0, value)
        self.entry_window.deiconify()
        self.entry_window.lift()
        self.fields[0].focus_set()

    def edit(self):
        if len(self.table.selection()) != 1:
            messagebox.showinfo("选择一台机器", "请在概览中选择一台机器进行编辑。")
            return
        self.entry_window.deiconify()
        self.entry_window.lift()
        if not self.table.selection():
            return
        self.editing = self.table.selection()[0]
        row = self.targets[self.editing]
        self.sudo_mode.set(row.get("sudo_mode", "关闭"))
        self.sudo_password.delete(0, tk.END)
        self.sudo_password.insert(0, row.get("sudo_password", ""))
        for field, value in zip(self.fields, (*row["target"], row["password"])):
            field.delete(0, tk.END)
            field.insert(0, value)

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
        if ident in self.targets:
            old = self.targets.pop(ident)
            if old["target"][:2] == target[:2]:
                key = old["key"]
            self.table.delete(ident)
        self.editing = None
        self.fields[3].delete(0, tk.END)
        self.insert(dict(target=target, password=password, key=key, due=0,
                         sudo_mode=self.sudo_mode.get(), sudo_password=self.sudo_password.get()))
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

    def probe(self, ident, target, password, known, elevation=None):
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
                                resource_status = resources["warning"] or f"采集成功 · {len(resources['devices'])} 个 NPU · {len(resources['processes'])} 条占用记录"
                            except npu.SudoError as exc:
                                status = str(exc)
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
            self.events.put((ident, status, key, pause, resources, resource_status))

    def tick(self):
        while not self.events.empty():
            ident, status, key, pause, resources, resource_status = self.events.get_nowait()
            row = self.targets.get(ident)
            if row is None:
                continue
            row["in_flight"] = False
            previous = (row["failures"], row["paused"])
            due = time.monotonic() + 10
            if key:
                address = self.table.set(ident, "地址")
                if messagebox.askyesno("首次连接", f"{address}\n\n{key}\n\n请与管理员提供的 SSH 主机指纹核对。信任此主机吗？"):
                    row["key"], due = key, 0
                    self.persist()
                else:
                    status, pause = "已暂停：未信任主机", True
            display_status = "已连接"
            if status == "连接成功":
                row["failures"] = 0
            elif not key and not pause:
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
            if not row["paused"] and not row["in_flight"] and row["due"] <= time.monotonic():
                row["due"] = float("inf")
                row["in_flight"] = True
                if not row["key"] or self.table.set(ident, "最近检测") == "—":
                    self.table.set(ident, "连接状态", "正在连接")
                threading.Thread(target=self.probe, daemon=True, args=(
                    ident, row["target"], row["password"], row["key"], dict(row)
                )).start()
        self.root.after(200, self.tick)


if __name__ == "__main__":
    window = tk.Tk()
    Monitor(window)
    window.mainloop()
