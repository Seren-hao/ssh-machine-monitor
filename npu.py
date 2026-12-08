import json
import codecs
import re
import shlex
import time


class SudoError(RuntimeError):
    pass


SUDO_PROMPT = "__MACHINE_MONITOR_SUDO_PASSWORD__"


def execute(transport, command, timeout=15, label="远程命令", on_output=None, elevation=None):
    settings = elevation or {}
    mode = settings.get("sudo_mode", "关闭")
    secret = settings.get("sudo_password") or settings.get("password", "")
    if mode == "密码":
        if not secret or "\n" in secret or "\r" in secret:
            raise SudoError("sudo 密码为空或包含换行，请编辑连接")
        command = "sudo -k -S -p " + shlex.quote(SUDO_PROMPT) + " -- sh -c " + shlex.quote(command)
    elif mode == "免密":
        command = "sudo -n -- sh -c " + shlex.quote(command)
    elif mode != "关闭":
        raise SudoError("未知 sudo 模式，请编辑连接")
    with transport.open_session(timeout=5) as channel:
        channel.settimeout(timeout)
        channel.exec_command(command)
        output, errors = bytearray(), bytearray()
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        password_sent = False
        deadline = time.monotonic() + timeout
        while True:
            if channel.recv_ready():
                chunk = channel.recv(65536)
                output.extend(chunk)
                decoded = decoder.decode(chunk)
                if on_output and decoded:
                    on_output(decoded)
            if channel.recv_stderr_ready():
                errors.extend(channel.recv_stderr(65536))
                if mode == "密码" and not password_sent and SUDO_PROMPT.encode() in errors:
                    channel.sendall((secret + "\n").encode("utf-8"))
                    channel.shutdown_write()
                    password_sent = True
            if len(output) + len(errors) > 2_000_000:
                raise RuntimeError("远端输出过大")
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                break
            if time.monotonic() > deadline:
                progress = output.decode("utf-8", errors="replace").strip()[-500:]
                raise TimeoutError(f"{label}等待超过 {timeout} 秒，远端完成状态未确认。最后输出：{progress or '尚无输出'}")
            time.sleep(0.02)
        code = channel.recv_exit_status()
        stdout = output.decode("utf-8", errors="replace")
        if code:
            detail = errors.decode("utf-8", errors="replace").replace(SUDO_PROMPT, "").strip() or stdout.strip() or f"命令退出码 {code}"
            if mode != "关闭":
                detail = detail.replace(secret, "[已隐藏]") if secret else detail
                raise SudoError(f"sudo 或提权后命令失败：{detail}")
            raise RuntimeError(detail)
        return stdout


def parse(raw):
    devices, processes = [], []
    process_section = False
    current = None
    for line in raw.splitlines():
        if "Process id" in line and "Process name" in line:
            process_section = True
            continue
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if process_section:
            if len(cells) < 4 or not cells[1].isdigit():
                continue
            ids = cells[0].split()
            if not ids or not all(value.isdigit() for value in ids):
                continue
            processes.append(dict(device="/".join(ids), pid=int(cells[1]), name=cells[2],
                                  memory=cells[3], cwd="待采集", executable="待采集"))
        elif len(cells) >= 4 and cells[0].isdigit():
            metrics = cells[3].split()
            current = dict(id=cells[0], name=cells[1], health=cells[2],
                           power=metrics[0] if metrics else "—",
                           temperature=metrics[1] if len(metrics) > 1 else "—",
                           utilization="—", memory="—")
            devices.append(current)
        elif current and len(cells) >= 4 and not cells[0]:
            values = cells[3].split()
            pairs = re.findall(r"(\d+)\s*/\s*(\d+)", cells[3])
            if values:
                current["utilization"] = values[0]
            if pairs:
                current["memory"] = " / ".join(pairs[-1])
    if not devices:
        raise ValueError("未识别到 NPU 设备，可能是驱动输出格式不受支持")
    for device in devices:
        matching = [p for p in processes if p["device"].split("/")[0] == device["id"]]
        utilization = device["utilization"]
        device["occupation"] = "被占用" if matching else "未发现占用进程"
        if not matching and utilization.isdigit() and int(utilization) > 0:
            device["occupation"] = "有负载，进程未报告"
    return dict(devices=devices, processes=processes, raw=raw, warning="")


def collect(transport, elevation=None):
    raw = execute(transport, "export PATH=/usr/local/Ascend/driver/tools:$PATH; LC_ALL=C npu-smi info", elevation=elevation)
    try:
        result = parse(raw)
    except ValueError as exc:
        return dict(devices=[], processes=[], raw=raw, warning=str(exc))
    pids = sorted({p["pid"] for p in result["processes"]})
    if not pids:
        return result
    script = """
import json, os
result = {}
for pid in PIDS:
    row = {}
    try:
        with open('/proc/%d/stat' % pid) as stream:
            row['starttime'] = stream.read().rsplit(')', 1)[1].split()[19]
    except OSError:
        row['starttime'] = None
    for field, suffix in [('cwd', 'cwd'), ('executable', 'exe')]:
        try:
            row[field] = os.readlink('/proc/%d/%s' % (pid, suffix))
        except PermissionError:
            row[field] = '权限不足'
        except FileNotFoundError:
            row[field] = '进程已退出或不在当前 PID 命名空间'
        except OSError as exc:
            row[field] = str(exc)
    result[str(pid)] = row
print(json.dumps(result))
""".replace("PIDS", repr(pids))
    try:
        details = json.loads(execute(transport, "python3 -c " + shlex.quote(script), elevation=elevation))
        for process in result["processes"]:
            process.update(details.get(str(process["pid"]), {}))
    except SudoError:
        raise
    except Exception as exc:
        result["warning"] = f"进程目录读取失败（需要远端 python3 和 /proc 访问权限）：{exc}"
        for process in result["processes"]:
            process["cwd"] = process["executable"] = "读取失败，见状态提示"
    return result
