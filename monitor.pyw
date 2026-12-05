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


def fingerprint(key):
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


class Monitor:
    def __init__(self, root):
        self.root = root
        root.title("多机 SSH 连接监控 v0.2.0")
        root.geometry("1100x500")
        root.minsize(950, 420)
        frame = ttk.Frame(root, padding=16)
        frame.pack(fill="both", expand=True)
        form = ttk.Frame(frame)
        form.pack(fill="x")
        self.fields = []
        for i, (label, value, width) in enumerate([
            ("机器 IP", "", 23), ("端口", "22", 6),
            ("用户名", "root", 13), ("密码", "", 18),
        ]):
            ttk.Label(form, text=label).grid(row=0, column=i, sticky="w")
            entry = ttk.Entry(form, width=width, show="*" if i == 3 else "")
            entry.insert(0, value)
            entry.grid(row=1, column=i, padx=(0, 8))
            self.fields.append(entry)
        ttk.Button(form, text="添加 / 更新并连接", command=self.add).grid(row=1, column=4)
        cols = ("地址", "用户", "连接状态", "最近检测")
        self.table = ttk.Treeview(frame, columns=cols, show="headings", selectmode="browse")
        for col, width in zip(cols, [180, 85, 580, 100]):
            self.table.heading(col, text=col)
            self.table.column(col, width=width)
        self.table.pack(fill="both", expand=True, pady=14)
        ttk.Button(frame, text="编辑选中机器", command=self.edit).pack(side="right")
        ttk.Button(frame, text="查看详细原因", command=self.details).pack(side="right")
        ttk.Button(frame, text="移除选中机器", command=self.remove).pack(side="right")
        ttk.Label(frame, text="每轮检测结束后 10 秒再次连接").pack(side="left")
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
        self.table.insert("", "end", iid=ident, values=(address, user, "等待连接", "—"))

    def edit(self):
        if not self.table.selection():
            return
        self.editing = self.table.selection()[0]
        row = self.targets[self.editing]
        for field, value in zip(self.fields, (*row["target"], row["password"])):
            field.delete(0, tk.END)
            field.insert(0, value)

    def details(self):
        if self.table.selection():
            messagebox.showinfo("连接结果", self.table.set(self.table.selection()[0], "连接状态"))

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

    def probe(self, ident, target, password, known):
        ip, port, user = target
        status, key, pause = "连接成功", None, False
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
            self.events.put((ident, status, key, pause))

    def tick(self):
        while not self.events.empty():
            ident, status, key, pause = self.events.get_nowait()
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
            row["due"] = float("inf") if pause else due
            self.table.set(ident, "连接状态", status)
            self.table.set(ident, "最近检测", datetime.now().strftime("%H:%M:%S"))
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
