import base64
import hashlib
import json
import shlex
import socket

import paramiko
import npu

DEFAULT_NOTICE = "各位同学好，这几台机器即将用于任务，请暂时不要占用 NPU 卡，并及时释放已有占用。感谢配合！"


def command(kind, processes=(), message="", force=False):
    if kind == "wall":
        if not message.strip() or len(message) > 4000:
            raise ValueError("通知须为 1–4000 个字符")
        if any(ord(c) < 32 and c not in "\n\t" for c in message):
            raise ValueError("通知中含有终端控制字符")
        return "printf '%s\\n' " + shlex.quote(message) + " | wall"
    if kind == "cache":
        return ("printf '阶段 1/2：正在同步磁盘，等待写回完成\\n' && sync && "
                "printf '阶段 2/2：同步完成，正在释放可回收文件页缓存\\n' && "
                "printf '1\\n' > /proc/sys/vm/drop_caches && printf '完成：页缓存释放请求已执行\\n'")
    if kind != "kill":
        raise ValueError("未知操作")
    targets = [(int(p["pid"]), str(p["starttime"])) for p in processes]
    if not targets or any(pid <= 1 or not start.isdigit() for pid, start in targets):
        raise ValueError("缺少可验证的进程身份，请等待监控刷新")
    script = """
import os, signal, json
results = []
for pid, expected in TARGETS:
    fd = None
    try:
        fd = os.pidfd_open(pid)
        with open('/proc/%d/stat' % pid) as stream:
            actual = stream.read().rsplit(')', 1)[1].split()[19]
        if actual != expected:
            results.append(str(pid) + ': 身份已变化，跳过')
            continue
        signal.pidfd_send_signal(fd, SIGNAL)
        results.append(str(pid) + ': 信号已发送，是否退出请查看后续监控')
    except ProcessLookupError:
        results.append(str(pid) + ': 已退出')
    except Exception as exc:
        results.append(str(pid) + ': ' + str(exc))
    finally:
        if fd is not None:
            os.close(fd)
print(json.dumps(results, ensure_ascii=False))
""".replace("TARGETS", repr(targets)).replace("SIGNAL", "signal.SIGKILL" if force else "signal.SIGTERM")
    return "python3 -c " + shlex.quote(script)


def run(row, remote_command, kind=None, on_output=None):
    ip, port, user = row["target"]
    with socket.create_connection((ip, port), timeout=5) as sock:
        with paramiko.Transport(sock) as transport:
            transport.auth_timeout = 5
            transport.banner_timeout = 5
            transport.start_client(timeout=7)
            key = transport.get_remote_server_key()
            actual = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
            if not row.get("key") or actual != row["key"]:
                raise RuntimeError("主机指纹未确认或已改变")
            transport.auth_password(user, row["password"])
            if not transport.is_authenticated():
                raise RuntimeError("认证失败")
            label = {"cache": "host 页缓存清理", "wall": "wall 通知", "kill": "结束进程"}.get(kind, "远程命令")
            return npu.execute(transport, remote_command, timeout=180 if kind == "cache" else 45,
                               label=label, on_output=on_output, elevation=row)
