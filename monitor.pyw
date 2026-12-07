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
        root.title("Ascend 机器监控 v0.6.0")
        root.geometry("1320x850")
        root.minsize(1040, 720)
        root.configure(bg="#edf2f8")
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure(".", font=("Microsoft YaHei UI", 10))
        style.configure("TFrame", background="#edf2f8")
        style.configure("TLabel", background="#edf2f8", foreground="#263449")
        style.configure("Title.TLabel", font=("Microsoft YaHei UI", 22, "bold"))
        style.configure("Summary.TLabel", font=("Microsoft YaHei UI", 12), foreground="#176cba")
        style.configure("Treeview", rowheight=31, background="white", fieldbackground="white", borderwidth=0)
        style.configure("Treeview.Heading", padding=8, background="#dce7f3", foreground="#243d5b")
        style.map("Treeview", background=[("selected", "#d8eaff")], foreground=[("selected", "#12355a")])
        style.configure("TButton", padding=(12, 7))
        style.configure("TNotebook.Tab", padding=(20, 12))
        style.configure("TLabelframe", background="#edf2f8")
        style.configure("TLabelframe.Label", background="#edf2f8", foreground="#263449", font=("Microsoft YaHei UI", 12, "bold"))
        frame = ttk.Frame(root, padding=20)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="Ascend 机器监控", style="Title.TLabel").pack(anchor="w")
        self.summary = ttk.Label(frame, text="添加机器，查看 NPU 和进程占用", style="Summary.TLabel")
        self.summary.pack(anchor="w", pady=(4, 16))
        self.pages = ttk.Notebook(frame)
        self.pages.pack(fill="both", expand=True)
        fleet = ttk.Frame(self.pages, padding=16)
        detail = ttk.Frame(self.pages, padding=16)
        manage = ttk.Frame(self.pages, padding=24)
        operations = ttk.Frame(self.pages, padding=24)
        for page, title in [(fleet, "机器概览"), (detail, "机器详情"), (manage, "机器管理"), (operations, "批量操作")]:
            self.pages.add(page, text=f"  {title}  ")
        ttk.Label(manage, text="添加或修改连接", style="Summary.TLabel").pack(anchor="w", pady=(0, 16))
        form = ttk.Frame(manage)
        form.pack(fill="x")
        self.fields = []
        for i, (label, value, width) in enumerate([
            ("机器 IP", "", 23), ("端口", "22", 6),
            ("用户名", "root", 13), ("密码", "", 18),
        ]):
            ttk.Label(form, text=label).grid(row=0, column=i, sticky="w")
            entry = ttk.Entry(form, width=width, show="*" if i == 3 else "")
            entry.insert(0, value)
            entry.grid(row=1, column=i, padx=(0, 8), pady=(5, 0))
            self.fields.append(entry)
        ttk.Button(form, text="添加 / 更新并连接", command=self.add).grid(row=1, column=4)
        toolbar = ttk.Frame(manage)
        toolbar.pack(fill="x", pady=(14, 8))
        for title, command in [("编辑机器", self.edit), ("移除机器", self.remove), ("查看连接原因", self.details), ("查看机器详情", self.open_details)]:
            ttk.Button(toolbar, text=title, command=command).pack(side="left", padx=(0, 8))
        ttk.Label(toolbar, text="自动刷新 · 每轮结束后 10 秒").pack(side="right")
        self.selected_label = ttk.Label(operations, text="请在机器概览中选择目标机器", wraplength=1000)
        self.selected_label.pack(anchor="w", pady=(0, 20))
        batch = ttk.Frame(operations)
        batch.pack(fill="x", pady=(0, 8))
        for title, kind, description in [
            ("发送通知", "wall", "向选中机器的登录终端广播通知，可编辑正文。"),
            ("释放 host 页缓存", "cache", "先同步磁盘，再释放可回收文件页缓存。需要 root，可能短暂增加磁盘读取。"),
            ("结束 NPU 进程", "kill", "核对进程清单后发送结束信号，将中断对应任务。"),
        ]:
            card = ttk.LabelFrame(batch, text=title, padding=18)
            card.pack(fill="x", pady=(0, 18))
            ttk.Label(card, text=description, wraplength=850).pack(side="left")
            ttk.Button(card, text="选择并确认", command=lambda value=kind: self.batch_dialog(value)).pack(side="right")
        self.action_busy = False
        fleet_toolbar = ttk.Frame(fleet)
        fleet_toolbar.pack(fill="x", pady=(0, 12))
        ttk.Label(fleet_toolbar, text="Ctrl / Shift 多选 · 双击查看详情").pack(side="left")
        ttk.Button(fleet_toolbar, text="添加机器", command=self.new_machine).pack(side="right")
        ttk.Button(fleet_toolbar, text="批量操作", command=lambda: self.pages.select(3)).pack(side="right", padx=8)
        self.table = self.make_table(fleet,
            ("地址", "连接状态", "占用状态", "占用 NPU", "负载未归属", "平均利用率", "显存 GiB", "进程数", "最近检测"),
            (170, 100, 135, 90, 95, 95, 145, 65, 100), 12, expand=True)
        self.table.configure(selectmode="extended")
        self.table.bind("<<TreeviewSelect>>", self.render)
        self.table.bind("<Double-1>", self.open_details)
        self.selection_title = ttk.Label(detail, text="选择机器查看资源", style="Summary.TLabel")
        self.selection_title.pack(anchor="w", pady=(14, 6))
        self.resource_status = ttk.Label(detail, text="", wraplength=1100)
        self.resource_status.pack(anchor="w", pady=(0, 8))
        tabs = ttk.Notebook(detail)
        tabs.pack(fill="both", expand=True)
        overview, raw_tab = ttk.Frame(tabs), ttk.Frame(tabs)
        tabs.add(overview, text="  NPU 与进程  ")
        tabs.add(raw_tab, text="  原始设备输出  ")
        self.device_table = self.make_table(overview,
            ("NPU", "型号", "状态", "健康", "利用率 %", "显存 MB", "温度 °C", "功耗 W"),
            (65, 130, 175, 65, 85, 150, 80, 90), 4)
        ttk.Label(overview, text="占用进程 · 选中进程可查看完整工作目录与可执行文件路径").pack(anchor="w", pady=(10, 5))
        self.process_table = self.make_table(overview,
            ("NPU", "PID", "进程名", "显存 MB", "工作目录"),
            (65, 90, 170, 100, 480), 3)
        self.process_table.bind("<<TreeviewSelect>>", self.show_process)
        self.process_details = tk.Text(overview, height=3, wrap="word", font=("Microsoft YaHei UI", 10),
                                       bg="#f5f8fc", fg="#263449", relief="flat", padx=10, pady=8)
        self.process_details.pack(fill="x", pady=(8, 0))
        self.process_details.configure(state="disabled")
        self.raw_text = tk.Text(raw_tab, wrap="none", font=("Consolas", 10), bg="#142338", fg="#d8e8fa")
        self.raw_text.pack(fill="both", expand=True)
        scroll = ttk.Scrollbar(raw_tab, orient="horizontal", command=self.raw_text.xview)
        scroll.pack(fill="x")
        self.raw_text.configure(xscrollcommand=scroll.set, state="disabled")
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
        dialog.geometry("760x560")
        dialog.transient(self.root)
        targets = tk.Text(dialog, height=12, wrap="word")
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
        notice = tk.Text(dialog, height=5, wrap="word")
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
                    output = actions.run(row, remote_command)
                    pending.put(f"{address}  {output.strip() or '命令执行成功（通知是否被阅读无法确认）'}")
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
            self.pages.select(1)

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
        self.selected_label.configure(text=f"已选择 {len(names)} 台机器  " + "、".join(names))
        self.refresh_overview()
        if not selected:
            self.selection_title.configure(text="选择机器查看资源")
            self.resource_status.configure(text="")
            return
        row = self.targets[selected[0]]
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
            process = self.targets[machine[0]]["resources"]["processes"][int(selected[0])]
            self.set_text(self.process_details, f"PID {process['pid']} · {process['name']}\n工作目录  {process['cwd']}\n可执行文件  {process['executable']}")

    def persist(self):
        try:
            storage.save(self.targets.values())
        except Exception as exc:
            messagebox.showerror("保存失败", f"本次修改尚未保存到磁盘。\n{exc}")

    def insert(self, row):
        self.sequence += 1
        ident = str(self.sequence)
        self.targets[ident] = row
        ip, port, user = row["target"]
        address = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
        self.table.insert("", "end", iid=ident, values=(address, "等待连接", "未知", "—", "—", "—", "—", "—", "—"))
        if not self.table.selection():
            self.table.selection_set(ident)
        self.refresh_overview()

    def new_machine(self):
        self.editing = None
        for entry, value in zip(self.fields, ("", "22", "root", "")):
            entry.delete(0, tk.END)
            entry.insert(0, value)
        self.pages.select(2)
        self.fields[0].focus_set()

    def edit(self):
        if len(self.table.selection()) != 1:
            messagebox.showinfo("选择一台机器", "请在概览中选择一台机器进行编辑。")
            return
        self.pages.select(2)
        if not self.table.selection():
            return
        self.editing = self.table.selection()[0]
        row = self.targets[self.editing]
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
        self.insert(dict(target=target, password=password, key=key, due=0))
        self.persist()

    def remove(self):
        for ident in self.table.selection():
            self.targets.pop(ident)
            self.table.delete(ident)
            if self.editing == ident:
                self.editing = None
        self.persist()
        self.render()

    def probe(self, ident, target, password, known):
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
                            status, pause = "连接失败：需要额外认证", True
                        else:
                            try:
                                resources = npu.collect(transport)
                                resource_status = resources["warning"] or f"采集成功 · {len(resources['devices'])} 个 NPU · {len(resources['processes'])} 条占用记录"
                            except Exception as exc:
                                resource_status = f"NPU 采集失败（SSH 已连接）：{exc}"
        except paramiko.BadAuthenticationType as exc:
            status, pause = "认证失败：服务器不支持密码登录，允许方式 " + ", ".join(exc.allowed_types), True
        except paramiko.AuthenticationException:
            status, pause = "认证失败：用户名或密码错误，或服务器禁止该账户登录（服务器未提供具体原因）", True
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
            status, pause = f"检测失败：{type(exc).__name__}", True
        finally:
            self.events.put((ident, status, key, pause, resources, resource_status))

    def tick(self):
        while not self.events.empty():
            ident, status, key, pause, resources, resource_status = self.events.get_nowait()
            row = self.targets.get(ident)
            if row is None:
                continue
            due = time.monotonic() + 10
            if key:
                address = self.table.set(ident, "地址")
                if messagebox.askyesno("首次连接", f"{address}\n\n{key}\n\n请与管理员提供的 SSH 主机指纹核对。信任此主机吗？"):
                    row["key"], due = key, 0
                    self.persist()
                else:
                    status, pause = "已暂停：未信任主机", True
            row["connection_status"] = status
            row["resources"] = resources
            row["resource_status"] = resource_status if status == "连接成功" else status
            row["due"] = float("inf") if pause else due
            self.table.set(ident, "连接状态", "已连接" if status == "连接成功" else "连接异常")
            self.table.set(ident, "最近检测", datetime.now().strftime("%H:%M:%S"))
            self.refresh_overview()
            if ident in self.table.selection():
                self.render()
        for ident, row in self.targets.items():
            if row["due"] <= time.monotonic():
                row["due"] = float("inf")
                if not row["key"] or self.table.set(ident, "最近检测") == "—":
                    self.table.set(ident, "连接状态", "正在连接")
                threading.Thread(target=self.probe, daemon=True, args=(
                    ident, row["target"], row["password"], row["key"]
                )).start()
        self.root.after(200, self.tick)


if __name__ == "__main__":
    window = tk.Tk()
    Monitor(window)
    window.mainloop()
