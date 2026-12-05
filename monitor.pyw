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


def fingerprint(key):
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


class Monitor:
    def __init__(self, root):
        self.root = root
        root.title("多机 SSH 连接监控")
        root.geometry("850x440")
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
        ttk.Button(form, text="添加并连接", command=self.add).grid(row=1, column=4)
        cols = ("地址", "用户", "连接状态", "最近检测")
        self.table = ttk.Treeview(frame, columns=cols, show="headings", selectmode="browse")
        for col, width in zip(cols, [180, 85, 300, 100]):
            self.table.heading(col, text=col)
            self.table.column(col, width=width)
        self.table.pack(fill="both", expand=True, pady=14)
        ttk.Button(frame, text="移除选中机器", command=self.remove).pack(side="right")
        ttk.Label(frame, text="每轮检测结束后 10 秒再次连接").pack(side="left")
        self.targets = {}
        self.events = queue.Queue()
        self.sequence = 0
        root.after(100, self.tick)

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
        if any(row["target"] == target for row in self.targets.values()):
            messagebox.showinfo("机器已存在", "如需修改凭据，请先移除已有记录。")
            return
        self.fields[3].delete(0, tk.END)
        self.sequence += 1
        ident = str(self.sequence)
        self.targets[ident] = dict(target=target, password=password, key=None, due=0)
        address = f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
        self.table.insert("", "end", iid=ident, values=(address, user, "等待连接", "—"))

    def remove(self):
        for ident in self.table.selection():
            self.targets.pop(ident)
            self.table.delete(ident)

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
        except paramiko.AuthenticationException:
            status, pause = "认证失败：请核对账号、密码及登录权限", True
        except ConnectionRefusedError:
            status = "连接失败：端口拒绝连接"
        except TimeoutError:
            status = "连接超时"
        except (OSError, EOFError, paramiko.SSHException) as exc:
            status = f"连接失败（{type(exc).__name__}）"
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
