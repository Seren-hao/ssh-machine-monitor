import json
import codecs
import re
import shlex
import time
import uuid


class SudoError(RuntimeError):
    pass


def execute(transport, command, timeout=15, label="远程命令", on_output=None, elevation=None):
    settings = elevation or {}
    target = settings.get("target")
    elevate = bool(target and target[2] != "root")
    secret = settings.get("password", "")
    marker = "__MONITOR_" + uuid.uuid4().hex
    script = (
        'export PATH=/usr/local/Ascend/driver/tools:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n'
        + ('test "$(id -u)" = 0 || exit 1\n' if elevate else "")
        + f"printf '%s\\n' '{marker}_READY' >&2\n"
        + f"printf '%s\\n' '{marker}_START' >&2\n"
        + "(\n" + command + "\n)\n"
        + "rc=$?\n"
        + f"printf '{marker}_END:%s\\n' \"$rc\" >&2\n"
        + 'exit "$rc"'
    )
    command = ("sudo -n -- /bin/sh -c " if elevate else "/bin/sh -c ") + shlex.quote(script)
    with transport.open_session(timeout=5) as channel:
        channel.settimeout(timeout)
        channel.exec_command(command)
        channel.shutdown_write()
        output, errors = bytearray(), bytearray()
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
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
            if len(output) + len(errors) > 2_000_000:
                raise RuntimeError("远端输出过大")
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                break
            if time.monotonic() > deadline:
                out_text = output.decode("utf-8", errors="replace")
                err_text = errors.decode("utf-8", errors="replace")
                phase = "提权或命令启动阶段" if elevate else "命令启动阶段"
                if marker + "_READY" in err_text:
                    phase = "执行环境已就绪"
                if marker + "_START" in err_text:
                    phase = "命令执行阶段"
                if marker + "_END:" in err_text:
                    phase = "命令已结束，等待 SSH 通道退出"
                if secret:
                    out_text = out_text.replace(secret, "[已隐藏]")
                    err_text = err_text.replace(secret, "[已隐藏]")
                detail = f"{label}等待超过 {timeout} 秒；{phase}，远端完成状态未确认。\nstdout：{out_text.strip()[-500:] or '无'}\nstderr：{err_text.strip()[-500:] or '无'}"
                raise TimeoutError(detail)
            time.sleep(0.02)
        code = channel.recv_exit_status()
        stdout = output.decode("utf-8", errors="replace")
        if code:
            detail = errors.decode("utf-8", errors="replace").strip() or stdout.strip() or f"命令退出码 {code}"
            if elevate:
                detail = detail.replace(secret, "[已隐藏]") if secret else detail
                raise SudoError(f"sudo 或提权后命令失败：{detail}。需要服务器允许免交互执行 sudo /bin/sh；仅授权 sudo su 的环境需管理员核对授权。")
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
    raw = execute(transport, "export PATH=/usr/local/Ascend/driver/tools:$PATH; LC_ALL=C npu-smi info", elevation=elevation, label="NPU 信息采集")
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
        details = json.loads(execute(transport, "python3 -c " + shlex.quote(script), elevation=elevation, label="进程目录采集"))
        for process in result["processes"]:
            process.update(details.get(str(process["pid"]), {}))
    except SudoError:
        raise
    except Exception as exc:
        result["warning"] = f"进程目录读取失败（需要远端 python3 和 /proc 访问权限）：{exc}"
        for process in result["processes"]:
            process["cwd"] = process["executable"] = "读取失败，见状态提示"
    return result
