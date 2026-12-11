import json
import codecs
import re
import shlex
import time
import uuid
import paramiko


class SudoError(RuntimeError):
    pass


class CommandError(RuntimeError):
    def __init__(self, detail, stdout, stderr, code):
        super().__init__(detail)
        self.stdout, self.stderr, self.code = stdout, stderr, code


def _redact(text, secrets_list):
    for item in secrets_list:
        if item:
            text = text.replace(item, "[已隐藏]")
    return text


def execute(transport, command, timeout=15, label="远程命令", on_output=None, elevation=None,
            stdin_secret=None, stdin_payload=None, redact_secrets=()):
    settings = elevation or {}
    target = settings.get("target")
    elevate = bool(target and target[2] != "root")
    secret = stdin_secret or settings.get("password", "")
    secrets_to_redact = [item for item in (secret, stdin_secret, *redact_secrets) if isinstance(item, str) and item]
    sensitive_stream = (stdin_secret is not None) or bool(redact_secrets)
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
        if stdin_payload is not None:
            channel.sendall((json.dumps(stdin_payload, ensure_ascii=False) + '\n').encode('utf-8'))
        elif stdin_secret is not None:
            channel.sendall((json.dumps(stdin_secret) + '\n').encode('utf-8'))
        channel.shutdown_write()
        output, errors = bytearray(), bytearray()
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        deadline = time.monotonic() + timeout
        while True:
            if channel.recv_ready():
                chunk = channel.recv(65536)
                output.extend(chunk)
                decoded = decoder.decode(chunk)
                if on_output and decoded and not sensitive_stream:
                    on_output(decoded)
            if channel.recv_stderr_ready():
                errors.extend(channel.recv_stderr(65536))
            if len(output) + len(errors) > 2_000_000:
                raise RuntimeError("远端输出过大")
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                break
            if time.monotonic() > deadline:
                out_text = _redact(output.decode("utf-8", errors="replace"), secrets_to_redact)
                err_text = _redact(errors.decode("utf-8", errors="replace"), secrets_to_redact)
                phase = "提权或命令启动阶段" if elevate else "命令启动阶段"
                if marker + "_READY" in err_text:
                    phase = "执行环境已就绪"
                if marker + "_START" in err_text:
                    phase = "命令执行阶段"
                if marker + "_END:" in err_text:
                    phase = "命令已结束，等待 SSH 通道退出"
                detail = f"{label}等待超过 {timeout} 秒；{phase}，远端完成状态未确认。\nstdout：{out_text.strip()[-500:] or '无'}\nstderr：{err_text.strip()[-500:] or '无'}"
                raise TimeoutError(detail)
            time.sleep(0.02)
        code = channel.recv_exit_status()
        stdout = output.decode("utf-8", errors="replace")
        stderr = errors.decode("utf-8", errors="replace")
        if sensitive_stream:
            stdout = _redact(stdout, secrets_to_redact)
            stderr = _redact(stderr, secrets_to_redact)
        if on_output and sensitive_stream and stdout:
            on_output(stdout)
        if code:
            detail = stderr.strip() or stdout.strip() or f"命令退出码 {code}"
            if secrets_to_redact:
                detail = _redact(detail, secrets_to_redact)
            if elevate:
                raise SudoError(f"sudo 或提权后命令失败：{detail}。需要服务器允许免交互执行 sudo /bin/sh；仅授权 sudo su 的环境需管理员核对授权。")
            raise CommandError(detail, stdout, stderr, code)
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
        elif len(cells) == 3 and re.fullmatch(r"\d+\s+\S*[A-Za-z]\S*", cells[0]):
            # 26.x: NPU and model share a cell; each NPU has multiple chips.
            number, name = cells[0].split(None, 1)
            metrics = cells[2].split()
            current = dict(id=number, npu_id=number, name=name, health=cells[1],
                           power=metrics[0] if metrics else "—",
                           temperature=metrics[1] if len(metrics) > 1 else "—",
                           utilization="—", memory="—")
            devices.append(current)
        elif current and len(cells) == 3 and re.fullmatch(r"\d+\s+\d+", cells[0]):
            chip, physical = cells[0].split()
            if "chip_id" in current:
                current = dict(current)
                devices.append(current)
            current.update(id=current["npu_id"] + "/" + chip,
                           chip_id=chip, physical_id=physical)
            values = cells[2].split()
            pairs = re.findall(r"(\d+)\s*/\s*(\d+)", cells[2])
            if values:
                current["utilization"] = values[0]
            if pairs:
                current["memory"] = " / ".join(pairs[-1])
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
        matching = [p for p in processes
                    if (p["device"] == device["id"] if "/" in p["device"] and "/" in device["id"]
                        else p["device"].split("/")[0] == device["id"].split("/")[0])]
        utilization = device["utilization"]
        device["occupation"] = "被占用" if matching else "未发现占用进程"
        if not matching and re.fullmatch(r"\d+(?:\.\d+)?", utilization) and float(utilization) > 0:
            device["occupation"] = "有负载，进程未报告"
    return dict(devices=devices, processes=processes, raw=raw, warning="")


def recover_process_paths(transport, details, password=None):
    if getattr(transport, '_monitor_proc_password_failed', False) is True:
        password = None
    # Only numeric proc paths and fixed read-only commands cross the sudo boundary.
    targets = [(int(pid), field, suffix)
               for pid, row in details.items() if str(pid).isdigit() and int(pid) > 0
               for field, suffix in [('cwd', 'cwd'), ('executable', 'exe')]
               if row.get(field) == '权限不足']
    if not targets:
        return []
    script = """
import json, subprocess, time, sys, os
os.environ['LC_ALL'] = 'C'
result = {}
errors = []
password = json.loads(sys.stdin.readline()) if HAS_PASSWORD else None
deadline = time.monotonic() + 5
for pid, field, suffix in TARGETS:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        errors.append('进程目录读取达到本轮时间上限')
        break
    try:
        value = subprocess.check_output(
            ['/usr/bin/sudo', '-n', '--', '/usr/bin/readlink', '--',
             '/proc/%d/%s' % (pid, suffix)],
            stdin=subprocess.DEVNULL, stderr=subprocess.PIPE,
            timeout=min(2, remaining))
        text = value.decode('utf-8', 'replace')
        result.setdefault(str(pid), {})[field] = text[:-1] if text.endswith('\\n') else text
    except subprocess.CalledProcessError as exc:
        error = (exc.stderr or b'').decode('utf-8', 'replace').strip()
        if password and 'a password is required' in error:
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    errors.append('进程目录读取达到本轮时间上限')
                    break
                value = subprocess.check_output(
                    ['/usr/bin/sudo', '-S', '-p', '', '--', '/usr/bin/readlink', '--',
                     '/proc/%d/%s' % (pid, suffix)],
                    input=(password + '\\n').encode('utf-8'), stderr=subprocess.PIPE,
                    timeout=min(2, remaining))
                text = value.decode('utf-8', 'replace')
                result.setdefault(str(pid), {})[field] = text[:-1] if text.endswith('\\n') else text
                continue
            except (OSError, subprocess.SubprocessError) as auth_exc:
                error = (getattr(auth_exc, 'stderr', None) or b'').decode('utf-8', 'replace').strip() or str(auth_exc)
                errors.append(error.replace(password, '[已隐藏]'))
                result['_auth_failed'] = True
                break  # Never retry a rejected password for every process.
        errors.append(error or 'readlink 未返回路径（进程可能已退出）')
        if 'sudo:' in error:
            break
        # A vanished process must not prevent reading the remaining processes.
    except (OSError, subprocess.SubprocessError) as exc:
        errors.append(str(exc))
        break
result['_errors'] = errors[:3]
print(json.dumps(result))
""".replace('TARGETS', repr(targets)).replace('HAS_PASSWORD', repr(bool(password)))
    kwargs = {'stdin_secret': password} if password else {}
    try:
        recovered = json.loads(execute(transport, 'python3 -c ' + shlex.quote(script),
                                       timeout=8, label='进程目录只读权限回退', **kwargs))
    except Exception:
        # An interrupted response cannot prove authentication was not attempted.
        if password and transport is not None:
            transport._monitor_proc_password_failed = True
        raise
    if recovered.get('_auth_failed') and transport is not None:
        transport._monitor_proc_password_failed = True
    for pid, field, _ in targets:
        value = recovered.get(str(pid), {}).get(field)
        if isinstance(value, str) and value.startswith('/'):
            details[str(pid)][field] = value
    return recovered.get('_errors', [])


def read_process_details(transport, script):
    # Retry only read-only queries on a still authenticated transport.
    # Never retry sudo authentication or deterministic command failures here.
    for attempt in range(2):
        try:
            return execute(transport, "python3 -c " + shlex.quote(script),
                           label="进程目录采集")
        except (EOFError, OSError, paramiko.SSHException):
            if attempt or transport is None or not transport.is_active():
                raise


def collect(transport, elevation=None):
    # Query as the SSH user first. Permission to run npu-smi does not imply
    # permission to run an arbitrary root shell (or vice versa).
    resolve = 'export PATH=/usr/local/bin:/usr/local/sbin:$PATH; npu_bin=$(command -v npu-smi) || exit 127; '
    command = resolve + 'LC_ALL=C "$npu_bin" info 2>&1'
    failure = None
    try:
        raw = execute(transport, command, label="NPU 信息采集")
    except CommandError as exc:
        failure = exc
        raw = exc.stdout + "\n" + exc.stderr
    access_error = re.search(r"dcmi module initialize failed|DrvMngGetConsoleLogLevel failed|permission denied", raw, re.I)
    target = (elevation or {}).get("target")
    if access_error and target and target[2] != "root":
        try:
            raw = execute(transport, resolve + 'LC_ALL=C sudo -n -- "$npu_bin" info 2>&1',
                          label="NPU 信息采集（sudo npu-smi）")
            failure = None
        except CommandError as exc:
            return dict(devices=[], processes=[], raw=raw + "\n" + exc.stdout + "\n" + exc.stderr,
                        warning="NPU 访问失败，sudo npu-smi 也未成功（SSH 已连接）：" + str(exc))
    if failure or re.search(r"dcmi module initialize failed|DrvMngGetConsoleLogLevel failed", raw, re.I):
        return dict(devices=[], processes=[], raw=raw,
                    warning="NPU 命令失败（SSH 已连接），请检查设备权限或驱动：" + (str(failure) if failure else raw.strip()))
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
    except (OSError, IndexError, ValueError):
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
        details = json.loads(read_process_details(transport, script))
        recovery_errors = []
        if target and target[2] != 'root':
            blocked = (elevation or {}).get('proc_password_blocked')
            password = (elevation or {}).get('password')
            if blocked is not None and blocked.is_set():
                password = None
            try:
                recovery_errors = recover_process_paths(transport, details, password)
            except Exception as exc:
                # A directory fallback must not discard already collected data.
                recovery_errors = [str(exc)]
            finally:
                if blocked is not None and getattr(transport, '_monitor_proc_password_failed', False) is True:
                    blocked.set()
            if blocked is not None and blocked.is_set():
                recovery_errors.append('密码提权失败或结果未确认，已停止自动密码尝试；请编辑连接并保存重连')
        for process in result["processes"]:
            process.update(details.get(str(process["pid"]), {}))
        denied = sum(any(p.get(field) == '权限不足' for field in ('cwd', 'executable'))
                     for p in result['processes'])
        if denied:
            result['warning'] = f'{denied} 条进程记录的目录或可执行文件权限不足（SSH 和 NPU 采集正常）。'
            if target and target[2] == 'root':
                result['warning'] += '请检查容器权限、/proc 挂载权限及 PID 命名空间。'
            else:
                result['warning'] += ('请使用有 /proc 读取权限的账号，或由管理员授权指定 /proc/PID/cwd、exe 的 '
                                      'sudo /usr/bin/readlink -- 查询；已尝试现有授权与可用的 SSH 登录密码。')
            if recovery_errors:
                diagnostic = '; '.join(recovery_errors)
                password = (elevation or {}).get('password')
                if password:
                    diagnostic = diagnostic.replace(password, '[已隐藏]')
                result['warning'] += ' 具体原因：' + diagnostic[:500]
                result['raw'] += '\n\n进程目录权限诊断：\n' + diagnostic[:2000]
    except SudoError:
        raise
    except Exception as exc:
        detail = str(exc)
        password = (elevation or {}).get("password")
        if password:
            detail = detail.replace(password, "[已隐藏]")
        result["warning"] = f"进程目录读取失败（NPU 数据已保留）：{detail}"
        result["raw"] += "\n\n进程目录采集诊断：\n" + detail[:2000]
        for process in result["processes"]:
            process["cwd"] = process["executable"] = "读取失败，见状态提示"
    return result
