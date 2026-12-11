import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import socket
import subprocess
import tempfile
from datetime import datetime, timezone

import paramiko
import npu

DEFAULT_BACKUP_DIR = "/var/backups/ssh-monitor-exclusive"
KEY_TYPES = (
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-dss",
)
FORBIDDEN_BACKUP_DIRS = {
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64",
    "/opt", "/proc", "/root", "/root/.ssh", "/run", "/sbin", "/srv",
    "/sys", "/tmp", "/usr", "/var",
}


def generate_temp_password(length=18):
    if length < 8:
        raise ValueError("随机密码长度不能小于 8")
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower = "abcdefghijkmnopqrstuvwxyz"
    digits = "23456789"
    symbols = "!@#%^&*_-+="
    pool = upper + lower + digits + symbols
    chars = [
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(symbols),
    ]
    chars.extend(secrets.choice(pool) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def validate_temp_password(password):
    if not isinstance(password, str) or not 4 <= len(password) <= 128:
        raise ValueError("临时密码长度须为 4–128 个字符")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in password):
        raise ValueError("临时密码不能包含换行或控制字符")
    return password


def validate_public_keys(text):
    if not isinstance(text, str):
        raise ValueError("公钥格式无效")
    lines = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in line):
            raise ValueError("公钥包含非法控制字符")
        parts = line.split()
        if len(parts) < 2 or parts[0] not in KEY_TYPES:
            raise ValueError(f"不支持的 SSH 公钥类型或格式：{line[:40]}")
        try:
            blob = base64.b64decode(parts[1], validate=True)
        except Exception as exc:
            raise ValueError("SSH 公钥 Base64 内容无效") from exc
        if len(blob) < 16:
            raise ValueError("SSH 公钥内容过短")
        lines.append(line)
    if not lines:
        raise ValueError("请至少提供一条有效的 SSH 公钥")
    return "\n".join(lines) + "\n"


def validate_backup_dir(path):
    if not isinstance(path, str):
        raise ValueError("远端备份目录无效")
    cleaned = path.strip()
    if not cleaned.startswith("/"):
        raise ValueError("远端备份目录必须为 Linux 绝对路径（以 / 开头）")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("远端备份目录不能包含控制字符")
    if ".." in cleaned.split("/"):
        raise ValueError("远端备份目录不能包含 ..")
    normalized = "/" + "/".join(part for part in cleaned.split("/") if part)
    if normalized in FORBIDDEN_BACKUP_DIRS or normalized.endswith("/.ssh"):
        raise ValueError(f"为防止误删系统或 SSH 目录，禁止使用 {normalized} 作为备份路径")
    if not re.fullmatch(r"/[A-Za-z0-9._/\-]+", normalized):
        raise ValueError("远端备份目录仅允许字母、数字及 / . _ - 字符")
    return normalized


def detect_default_local_pubkey():
    ssh_dir = Path.home() / ".ssh"
    for name in ("id_ed25519.pub", "id_ecdsa.pub", "id_rsa.pub"):
        candidate = ssh_dir / name
        if candidate.is_file():
            try:
                content = candidate.read_text(encoding="utf-8").strip()
                validate_public_keys(content)
                return str(candidate), content
            except Exception:
                continue
    return None, ""


def default_keys_dir():
    base = os.environ.get("LOCALAPPDATA")
    if base:
        return Path(base) / "MachineMonitor" / "exclusive_keys"
    return Path.home() / ".machine_monitor" / "exclusive_keys"


def _pubkey_fingerprint(public_key_line):
    blob = base64.b64decode(public_key_line.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def generate_temp_keypair(label=None):
    comment = label or f"monitor-exclusive-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519

        private_key = ed25519.Ed25519PrivateKey.generate()
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.OpenSSH,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")
        public_body = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        ).decode("utf-8")
        public_line = f"{public_body} {comment}"
        return private_pem, public_line, _pubkey_fingerprint(public_line)
    except Exception:
        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = Path(tmpdir) / "temp_key"
            subprocess.run(
                ["ssh-keygen", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(key_path)],
                check=True,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            private_pem = key_path.read_text(encoding="utf-8")
            public_line = Path(str(key_path) + ".pub").read_text(encoding="utf-8").strip()
            return private_pem, public_line, _pubkey_fingerprint(public_line)


def save_temp_private_key(private_key_pem, directory=None, name=None):
    target_dir = Path(directory) if directory else default_keys_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    filename = name or f"exclusive_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}.key"
    path = target_dir / filename
    descriptor, temporary = tempfile.mkstemp(dir=target_dir)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(private_key_pem)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    if os.name == "nt":
        username = os.environ.get("USERNAME")
        if username:
            try:
                subprocess.run(
                    ["icacls", str(path), "/inheritance:r", "/grant:r", f"{username}:F"],
                    check=False,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except OSError:
                pass
    else:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return str(path)


def _open_transport(row, password=None):
    ip, port, user = row["target"]
    secret = row["password"] if password is None else password
    sock = socket.create_connection((ip, port), timeout=7)
    try:
        transport = paramiko.Transport(sock)
        try:
            transport.auth_timeout = 7
            transport.banner_timeout = 7
            transport.start_client(timeout=10)
            key = transport.get_remote_server_key()
            actual = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
            if not row.get("key") or actual != row["key"]:
                raise RuntimeError("主机指纹未确认或已改变")
            transport.auth_password(user, secret)
            if not transport.is_authenticated():
                raise RuntimeError("SSH 认证失败")
            return sock, transport
        except Exception:
            transport.close()
            raise
    except Exception:
        sock.close()
        raise


def verify_password_login(row, password):
    sock, transport = _open_transport(row, password=password)
    try:
        return True
    finally:
        transport.close()
        sock.close()


def build_stage_backup_command(target_user, backup_dir):
    script = r"""
import base64, hashlib, json, os, pwd, shlex, stat, sys
from datetime import datetime, timezone

target_user = TARGET_USER
backup_root = BACKUP_DIR

if os.geteuid() != 0:
    sys.stderr.write("需要 root 权限才能执行独占锁定\n")
    sys.exit(2)

try:
    pw = pwd.getpwnam(target_user)
except KeyError:
    sys.stderr.write(f"目标用户不存在: {target_user}\n")
    sys.exit(3)

user_backup_dir = os.path.join(backup_root, target_user)
meta_path = os.path.join(user_backup_dir, "backup_meta.json")
if os.path.exists(meta_path):
    try:
        existing = json.loads(open(meta_path, "r", encoding="utf-8").read())
    except Exception:
        existing = {}
    print(json.dumps({
        "already_locked": True,
        "remote_backup_dir": user_backup_dir,
        "locked_at": existing.get("locked_at", ""),
        "state": existing.get("state", "unknown"),
    }, ensure_ascii=False))
    sys.exit(0)

shadow_hash = None
try:
    with open("/etc/shadow", "r", encoding="utf-8", errors="surrogateescape") as fh:
        for line in fh:
            parts = line.rstrip("\n").split(":")
            if parts and parts[0] == target_user:
                shadow_hash = parts[1] if len(parts) > 1 else ""
                break
except OSError as exc:
    sys.stderr.write(f"无法读取 /etc/shadow: {exc}\n")
    sys.exit(4)

if shadow_hash is None:
    sys.stderr.write(f"/etc/shadow 中未找到用户: {target_user}\n")
    sys.exit(5)

ssh_dir = os.path.join(pw.pw_dir, ".ssh")

def read_key_file(path):
    if not os.path.exists(path):
        return False, 0o600, b"", ""
    st = os.stat(path)
    data = open(path, "rb").read()
    return True, stat.S_IMODE(st.st_mode), data, hashlib.sha256(data).hexdigest()

ak_path = os.path.join(ssh_dir, "authorized_keys")
ak2_path = os.path.join(ssh_dir, "authorized_keys2")
ak_existed, ak_mode, ak_data, ak_sha = read_key_file(ak_path)
ak2_existed, ak2_mode, ak2_data, ak2_sha = read_key_file(ak2_path)

os.makedirs(backup_root, mode=0o700, exist_ok=True)
os.chmod(backup_root, 0o700)
os.makedirs(user_backup_dir, mode=0o700, exist_ok=True)
os.chmod(user_backup_dir, 0o700)

def write_atomic(path, raw_bytes, mode):
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw_bytes)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

if ak_existed:
    bak_ak = os.path.join(user_backup_dir, "authorized_keys.bak")
    write_atomic(bak_ak, ak_data, 0o600)
    if hashlib.sha256(open(bak_ak, "rb").read()).hexdigest() != ak_sha:
        sys.stderr.write("备份 authorized_keys 校验失败\n")
        sys.exit(6)

if ak2_existed:
    bak_ak2 = os.path.join(user_backup_dir, "authorized_keys2.bak")
    write_atomic(bak_ak2, ak2_data, 0o600)
    if hashlib.sha256(open(bak_ak2, "rb").read()).hexdigest() != ak2_sha:
        sys.stderr.write("备份 authorized_keys2 校验失败\n")
        sys.exit(7)

locked_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
meta = {
    "version": 1,
    "state": "staged",
    "target_user": target_user,
    "home_dir": pw.pw_dir,
    "uid": pw.pw_uid,
    "gid": pw.pw_gid,
    "locked_at": locked_at,
    "remote_backup_dir": user_backup_dir,
    "shadow_hash": shadow_hash,
    "auth_keys_existed": ak_existed,
    "auth_keys_mode": ak_mode,
    "auth_keys_sha256": ak_sha,
    "auth_keys2_existed": ak2_existed,
    "auth_keys2_mode": ak2_mode,
    "auth_keys2_sha256": ak2_sha,
}
write_atomic(meta_path, json.dumps(meta, ensure_ascii=False, indent=2).encode("utf-8"), 0o600)

restore_sh = "#!/bin/sh\nset -eu\n"
restore_sh += f"USER_NAME={shlex.quote(target_user)}\n"
restore_sh += f"SSH_DIR={shlex.quote(ssh_dir)}\n"
restore_sh += f"BAK_DIR={shlex.quote(user_backup_dir)}\n"
restore_sh += 'mkdir -p "$SSH_DIR"\n'
if ak_existed:
    restore_sh += 'cp "$BAK_DIR/authorized_keys.bak" "$SSH_DIR/authorized_keys"\n'
    restore_sh += f'chmod {oct(ak_mode)[2:]} "$SSH_DIR/authorized_keys"\n'
    restore_sh += f'chown {pw.pw_uid}:{pw.pw_gid} "$SSH_DIR/authorized_keys"\n'
else:
    restore_sh += 'rm -f "$SSH_DIR/authorized_keys"\n'
if ak2_existed:
    restore_sh += 'cp "$BAK_DIR/authorized_keys2.bak" "$SSH_DIR/authorized_keys2"\n'
    restore_sh += f'chmod {oct(ak2_mode)[2:]} "$SSH_DIR/authorized_keys2"\n'
    restore_sh += f'chown {pw.pw_uid}:{pw.pw_gid} "$SSH_DIR/authorized_keys2"\n'
else:
    restore_sh += 'rm -f "$SSH_DIR/authorized_keys2"\n'
restore_sh += f"printf '%s:%s\\n' {shlex.quote(target_user)} {shlex.quote(shadow_hash)} | chpasswd -e\n"
restore_sh += 'echo "Restored authorized_keys and password for $USER_NAME"\n'
write_atomic(os.path.join(user_backup_dir, "restore.sh"), restore_sh.encode("utf-8"), 0o700)

result = {
    "already_locked": False,
    "target_user": target_user,
    "home_dir": pw.pw_dir,
    "uid": pw.pw_uid,
    "gid": pw.pw_gid,
    "locked_at": locked_at,
    "remote_backup_dir": user_backup_dir,
    "shadow_hash": shadow_hash,
    "auth_keys_existed": ak_existed,
    "auth_keys_mode": ak_mode,
    "auth_keys_sha256": ak_sha,
    "auth_keys_b64": base64.b64encode(ak_data).decode("ascii"),
    "auth_keys2_existed": ak2_existed,
    "auth_keys2_mode": ak2_mode,
    "auth_keys2_sha256": ak2_sha,
    "auth_keys2_b64": base64.b64encode(ak2_data).decode("ascii"),
}
print(json.dumps(result, ensure_ascii=False))
""".replace("TARGET_USER", repr(target_user)).replace("BACKUP_DIR", repr(backup_dir))
    return "python3 -c " + shlex.quote(script)


def build_apply_lock_command(target_user, backup_dir, kick_others=True, keep_same_ip=False):
    script = r"""
import json, os, pwd, re, shutil, signal, subprocess, sys, time

payload = json.loads(sys.stdin.readline())
temp_password = payload["temp_password"]
public_keys = payload["public_keys"]

target_user = TARGET_USER
backup_root = BACKUP_DIR
kick_others = KICK_OTHERS
keep_same_ip = KEEP_SAME_IP

if os.geteuid() != 0:
    sys.stderr.write("需要 root 权限才能执行独占锁定\n")
    sys.exit(2)

pw = pwd.getpwnam(target_user)
user_backup_dir = os.path.join(backup_root, target_user)
meta_path = os.path.join(user_backup_dir, "backup_meta.json")
if not os.path.exists(meta_path):
    sys.stderr.write("未找到远端备份元数据，已中止以防丢失原始配置\n")
    sys.exit(3)

ssh_dir = os.path.join(pw.pw_dir, ".ssh")
os.makedirs(ssh_dir, mode=0o700, exist_ok=True)
os.chmod(ssh_dir, 0o700)
os.chown(ssh_dir, pw.pw_uid, pw.pw_gid)

ak_path = os.path.join(ssh_dir, "authorized_keys")
ak2_path = os.path.join(ssh_dir, "authorized_keys2")

tmp_ak = os.path.join(ssh_dir, f".authorized_keys.tmp.{os.getpid()}")
fd = os.open(tmp_ak, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
        stream.write(public_keys)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(tmp_ak, 0o600)
    os.chown(tmp_ak, pw.pw_uid, pw.pw_gid)
    os.replace(tmp_ak, ak_path)
finally:
    if os.path.exists(tmp_ak):
        os.unlink(tmp_ak)

removed_ak2 = False
if os.path.exists(ak2_path):
    os.unlink(ak2_path)
    removed_ak2 = True

chpasswd_bin = shutil.which("chpasswd") or "/usr/sbin/chpasswd"
proc = subprocess.run(
    [chpasswd_bin],
    input=f"{target_user}:{temp_password}\n".encode("utf-8"),
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
)
if proc.returncode != 0:
    err = proc.stderr.decode("utf-8", errors="replace").strip()
    sys.stderr.write(f"更改密码失败: {err}\n")
    sys.exit(4)

meta = json.loads(open(meta_path, "r", encoding="utf-8").read())
meta["state"] = "locked"
tmp_meta = f"{meta_path}.tmp.{os.getpid()}"
fd = os.open(tmp_meta, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(meta, stream, ensure_ascii=False, indent=2)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(tmp_meta, 0o600)
    os.replace(tmp_meta, meta_path)
finally:
    if os.path.exists(tmp_meta):
        os.unlink(tmp_meta)


def read_stat(pid):
    try:
        raw = open(f"/proc/{pid}/stat", "r", encoding="utf-8", errors="replace").read()
        rest = raw.rsplit(")", 1)[1].split()
        return int(rest[1]), rest[19]
    except Exception:
        return None, None


def read_comm(pid):
    try:
        return open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace").read().strip()
    except Exception:
        return ""


def read_cmdline(pid):
    try:
        raw = open(f"/proc/{pid}/cmdline", "rb").read()
        return raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
    except Exception:
        return ""


def read_ssh_ip(pid):
    try:
        raw = open(f"/proc/{pid}/environ", "rb").read()
        for entry in raw.split(b"\x00"):
            if entry.startswith((b"SSH_CONNECTION=", b"SSH_CLIENT=")):
                value = entry.split(b"=", 1)[1].decode("utf-8", errors="replace").strip()
                if value:
                    return value.split()[0]
    except Exception:
        return None
    return None


kicked = []
kept_same_ip = []

if kick_others:
    ancestors = set()
    cur = os.getpid()
    while cur and cur > 1 and cur not in ancestors:
        ancestors.add(cur)
        ppid, _ = read_stat(cur)
        if not ppid or ppid == cur:
            break
        cur = ppid
    ancestors.add(1)

    master_pids = set()
    for pidfile in ("/run/sshd.pid", "/var/run/sshd.pid"):
        try:
            text = open(pidfile, "r", encoding="utf-8").read().strip()
            if text.isdigit():
                master_pids.add(int(text))
        except OSError:
            pass

    all_pids = []
    ppid_map = {}
    children_map = {}
    starttime_map = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        ppid, start = read_stat(pid)
        if ppid is None:
            continue
        all_pids.append(pid)
        ppid_map[pid] = ppid
        starttime_map[pid] = start
        children_map.setdefault(ppid, []).append(pid)

    my_ip = None
    for env_key in ("SSH_CONNECTION", "SSH_CLIENT"):
        val = os.environ.get(env_key, "").strip()
        if val:
            my_ip = val.split()[0]
            break
    if not my_ip:
        for anc in ancestors:
            my_ip = read_ssh_ip(anc)
            if my_ip:
                break

    session_re = re.compile(
        r"^(?:sshd|sshd-session):\s+(?:\[(?:accepted|net|rexec)\]|(\S+)(?:@(\S+)|\s+\[(?:priv|net|accepted)\]))"
    )
    candidates = {}
    for pid in all_pids:
        if pid <= 1 or pid in ancestors or pid in master_pids:
            continue
        comm = read_comm(pid)
        cmdline = read_cmdline(pid)
        if comm not in ("sshd", "sshd-session") and not cmdline.startswith(("sshd:", "sshd-session:")):
            continue
        if "[listener]" in cmdline or "/sshd" in cmdline or "sshd -D" in cmdline:
            master_pids.add(pid)
            continue
        if session_re.match(cmdline):
            candidates[pid] = cmdline

    def session_ip(pid):
        queue = [pid]
        seen = set()
        while queue:
            node = queue.pop(0)
            if node in seen:
                continue
            seen.add(node)
            ip = read_ssh_ip(node)
            if ip:
                return ip
            queue.extend(children_map.get(node, ()))
        return None

    protected_sessions = set()
    if keep_same_ip and my_ip:
        for pid in candidates:
            if session_ip(pid) == my_ip:
                protected_sessions.add(pid)
                parent = ppid_map.get(pid)
                if parent in candidates:
                    protected_sessions.add(parent)
                for child in children_map.get(pid, ()):
                    if child in candidates:
                        protected_sessions.add(child)

    targets = {}
    for pid, cmdline in candidates.items():
        if pid in protected_sessions:
            kept_same_ip.append({"pid": pid, "cmdline": cmdline})
            continue
        targets[pid] = (cmdline, starttime_map.get(pid))

    for pid, (cmdline, _) in targets.items():
        try:
            os.kill(pid, signal.SIGTERM)
            kicked.append({"pid": pid, "cmdline": cmdline, "signal": "SIGTERM"})
        except ProcessLookupError:
            pass
        except PermissionError:
            pass

    if targets:
        deadline = time.monotonic() + 0.8
        remaining = dict(targets)
        while remaining and time.monotonic() < deadline:
            for pid in list(remaining):
                _, current_start = read_stat(pid)
                if current_start is None or current_start != remaining[pid][1]:
                    remaining.pop(pid, None)
            if remaining:
                time.sleep(0.1)
        for pid, (cmdline, expected_start) in remaining.items():
            _, current_start = read_stat(pid)
            if current_start == expected_start:
                try:
                    os.kill(pid, signal.SIGKILL)
                    for item in kicked:
                        if item["pid"] == pid:
                            item["signal"] = "SIGKILL"
                            break
                except OSError:
                    pass

print(json.dumps({
    "ok": True,
    "removed_ak2": removed_ak2,
    "kicked": kicked,
    "kept_same_ip": kept_same_ip,
}, ensure_ascii=False))
""".replace("TARGET_USER", repr(target_user)) \
        .replace("BACKUP_DIR", repr(backup_dir)) \
        .replace("KICK_OTHERS", repr(bool(kick_others))) \
        .replace("KEEP_SAME_IP", repr(bool(keep_same_ip)))
    return "python3 -c " + shlex.quote(script)


def build_restore_command(target_user, backup_dir):
    script = r"""
import base64, hashlib, json, os, pwd, shutil, subprocess, sys

fallback = json.loads(sys.stdin.readline())
target_user = TARGET_USER
backup_root = BACKUP_DIR

if os.geteuid() != 0:
    sys.stderr.write("需要 root 权限才能执行恢复解锁\n")
    sys.exit(2)

pw = pwd.getpwnam(target_user)
ssh_dir = os.path.join(pw.pw_dir, ".ssh")
user_backup_dir = fallback.get("remote_backup_dir") or os.path.join(backup_root, target_user)
meta_path = os.path.join(user_backup_dir, "backup_meta.json")

meta = None
source = "local"
if os.path.exists(meta_path):
    meta = json.loads(open(meta_path, "r", encoding="utf-8").read())
    source = "remote"

def load_backup_bytes(filename, existed_key, b64_key, sha_key):
    if meta is not None:
        existed = bool(meta.get(existed_key, False))
        mode = int(meta.get(mode_key_for(existed_key), 0o600))
        expected_sha = meta.get(sha_key, "")
        if not existed:
            return False, mode, b"", expected_sha
        bak_file = os.path.join(user_backup_dir, filename)
        if os.path.exists(bak_file):
            raw = open(bak_file, "rb").read()
            return True, mode, raw, expected_sha
    existed = bool(fallback.get(existed_key, False))
    mode = int(fallback.get(mode_key_for(existed_key), 0o600))
    expected_sha = fallback.get(sha_key, "")
    if not existed:
        return False, mode, b"", expected_sha
    raw = base64.b64decode(fallback.get(b64_key, ""))
    return True, mode, raw, expected_sha

def mode_key_for(existed_key):
    return existed_key.replace("_existed", "_mode")

ak_existed, ak_mode, ak_bytes, ak_sha = load_backup_bytes(
    "authorized_keys.bak", "auth_keys_existed", "auth_keys_b64", "auth_keys_sha256"
)
ak2_existed, ak2_mode, ak2_bytes, ak2_sha = load_backup_bytes(
    "authorized_keys2.bak", "auth_keys2_existed", "auth_keys2_b64", "auth_keys2_sha256"
)

def restore_file(path, existed, mode, data, expected_sha):
    if not existed:
        if os.path.exists(path):
            os.unlink(path)
        return "removed"
    if expected_sha and hashlib.sha256(data).hexdigest() != expected_sha:
        sys.stderr.write(f"备份文件校验和不匹配: {path}\n")
        sys.exit(5)
    os.makedirs(ssh_dir, mode=0o700, exist_ok=True)
    os.chmod(ssh_dir, 0o700)
    os.chown(ssh_dir, pw.pw_uid, pw.pw_gid)
    tmp = os.path.join(ssh_dir, f".restore.tmp.{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp, mode)
        os.chown(tmp, pw.pw_uid, pw.pw_gid)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return "restored"

ak_status = restore_file(os.path.join(ssh_dir, "authorized_keys"), ak_existed, ak_mode, ak_bytes, ak_sha)
ak2_status = restore_file(os.path.join(ssh_dir, "authorized_keys2"), ak2_existed, ak2_mode, ak2_bytes, ak2_sha)

shadow_hash = (meta or {}).get("shadow_hash") or fallback.get("shadow_hash") or ""
original_password = fallback.get("original_password") or ""
chpasswd_bin = shutil.which("chpasswd") or "/usr/sbin/chpasswd"
password_method = None

if shadow_hash:
    proc = subprocess.run(
        [chpasswd_bin, "-e"],
        input=f"{target_user}:{shadow_hash}\n".encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode == 0:
        password_method = "shadow_hash"
    else:
        usermod_bin = shutil.which("usermod") or "/usr/sbin/usermod"
        proc2 = subprocess.run(
            [usermod_bin, "-p", shadow_hash, target_user],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if proc2.returncode == 0:
            password_method = "usermod_hash"

if password_method is None:
    if not original_password:
        sys.stderr.write("无法恢复原密码：既无有效 shadow 哈希也无本地原密码备份\n")
        sys.exit(6)
    proc = subprocess.run(
        [chpasswd_bin],
        input=f"{target_user}:{original_password}\n".encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        sys.stderr.write(f"恢复原始密码失败: {err}\n")
        sys.exit(7)
    password_method = "original_password"

cleaned_remote_backup = False
if os.path.isdir(user_backup_dir):
    for name in ("authorized_keys.bak", "authorized_keys2.bak", "backup_meta.json", "restore.sh"):
        candidate = os.path.join(user_backup_dir, name)
        if os.path.exists(candidate):
            os.unlink(candidate)
    try:
        os.rmdir(user_backup_dir)
        cleaned_remote_backup = True
    except OSError:
        pass
    try:
        os.rmdir(backup_root)
    except OSError:
        pass

print(json.dumps({
    "ok": True,
    "source": source,
    "authorized_keys": ak_status,
    "authorized_keys2": ak2_status,
    "password_method": password_method,
    "cleaned_remote_backup": cleaned_remote_backup,
}, ensure_ascii=False))
""".replace("TARGET_USER", repr(target_user)).replace("BACKUP_DIR", repr(backup_dir))
    return "python3 -c " + shlex.quote(script)


def lock_machine(
    row,
    temp_password,
    public_keys,
    backup_dir=DEFAULT_BACKUP_DIR,
    kick_others=True,
    keep_same_ip=False,
    key_mode="custom",
    temp_key_path=None,
    on_output=None,
    on_backup_ready=None,
):
    validate_temp_password(temp_password)
    normalized_keys = validate_public_keys(public_keys)
    clean_backup_dir = validate_backup_dir(backup_dir)
    if row.get("exclusive") and row["exclusive"].get("state") == "locked":
        raise RuntimeError("该机器本地已处于独占锁定状态，请先恢复解锁，避免覆盖原始备份")

    target_user = row["target"][2]
    log = on_output or (lambda _msg: None)
    log("阶段 1/4：连接服务器并备份原有公钥与密码哈希…")
    sock, transport = _open_transport(row)
    try:
        stage_cmd = build_stage_backup_command(target_user, clean_backup_dir)
        stage_raw = npu.execute(
            transport,
            stage_cmd,
            timeout=30,
            label="独占锁定（备份原始凭据）",
            elevation=row,
        )
        stage = json.loads(stage_raw)
        if stage.get("already_locked"):
            raise RuntimeError(
                f"远端已存在独占备份（{stage.get('remote_backup_dir')}），已中止以防覆盖原始密钥和密码；请先恢复解锁"
            )

        backup_record = {
            "version": 1,
            "state": "staged",
            "target_user": target_user,
            "locked_at": stage["locked_at"],
            "backup_root": clean_backup_dir,
            "remote_backup_dir": stage["remote_backup_dir"],
            "original_password": row["password"],
            "shadow_hash": stage["shadow_hash"],
            "auth_keys_existed": stage["auth_keys_existed"],
            "auth_keys_mode": stage["auth_keys_mode"],
            "auth_keys_sha256": stage["auth_keys_sha256"],
            "auth_keys_b64": stage["auth_keys_b64"],
            "auth_keys2_existed": stage["auth_keys2_existed"],
            "auth_keys2_mode": stage["auth_keys2_mode"],
            "auth_keys2_sha256": stage["auth_keys2_sha256"],
            "auth_keys2_b64": stage["auth_keys2_b64"],
            "key_mode": key_mode,
            "temp_key_path": temp_key_path,
            "temp_pubkey_fingerprint": _pubkey_fingerprint(normalized_keys.splitlines()[0]),
        }
        if on_backup_ready:
            on_backup_ready(dict(backup_record))
        log(f"阶段 2/4：已将原公钥迁移备份至 {stage['remote_backup_dir']}，正在写入新公钥、更改临时密码"
            + ("并踢掉其他 SSH 连接…" if kick_others else "…"))

        apply_cmd = build_apply_lock_command(
            target_user, clean_backup_dir, kick_others=kick_others, keep_same_ip=keep_same_ip
        )
        apply_raw = npu.execute(
            transport,
            apply_cmd,
            timeout=45,
            label="独占锁定（替换密钥与密码）",
            elevation=row,
            stdin_payload={"temp_password": temp_password, "public_keys": normalized_keys},
            redact_secrets=(temp_password, row["password"]),
        )
        apply_res = json.loads(apply_raw)
    finally:
        transport.close()
        sock.close()

    backup_record["state"] = "locked"
    backup_record["kicked_count"] = len(apply_res.get("kicked", []))
    log("阶段 3/4：正在使用新临时密码验证 SSH 登录…")
    verified = False
    verify_error = None
    try:
        verify_password_login(row, temp_password)
        verified = True
    except Exception as exc:
        verify_error = str(exc)

    kicked_count = len(apply_res.get("kicked", []))
    kept_count = len(apply_res.get("kept_same_ip", []))
    summary = f"阶段 4/4：独占锁定完成（踢掉 {kicked_count} 个其他 SSH 连接"
    if kept_count:
        summary += f"，保留 {kept_count} 个同源 IP 连接"
    summary += "；新密码登录验证通过）" if verified else f"；新密码验证提示：{verify_error}）"
    log(summary)

    return {
        "backup": backup_record,
        "kicked": apply_res.get("kicked", []),
        "kept_same_ip": apply_res.get("kept_same_ip", []),
        "verified": verified,
        "verify_error": verify_error,
    }


def restore_machine(row, on_output=None):
    exclusive = row.get("exclusive")
    if not exclusive:
        raise RuntimeError("该机器没有本地独占锁定记录")

    target_user = exclusive.get("target_user") or row["target"][2]
    backup_root = exclusive.get("backup_root") or DEFAULT_BACKUP_DIR
    original_password = exclusive.get("original_password", "")
    log = on_output or (lambda _msg: None)
    log("阶段 1/3：连接服务器准备恢复原始公钥与密码…")

    candidates = [row["password"]]
    if original_password and original_password not in candidates:
        candidates.append(original_password)

    sock = transport = None
    last_error = None
    for secret in candidates:
        try:
            sock, transport = _open_transport(row, password=secret)
            break
        except Exception as exc:
            last_error = exc
    if transport is None:
        raise RuntimeError(f"无法连接服务器以恢复：{last_error}")

    try:
        restore_cmd = build_restore_command(target_user, backup_root)
        fallback_payload = {
            "remote_backup_dir": exclusive.get("remote_backup_dir", ""),
            "shadow_hash": exclusive.get("shadow_hash", ""),
            "original_password": original_password,
            "auth_keys_existed": exclusive.get("auth_keys_existed", False),
            "auth_keys_mode": exclusive.get("auth_keys_mode", 0o600),
            "auth_keys_sha256": exclusive.get("auth_keys_sha256", ""),
            "auth_keys_b64": exclusive.get("auth_keys_b64", ""),
            "auth_keys2_existed": exclusive.get("auth_keys2_existed", False),
            "auth_keys2_mode": exclusive.get("auth_keys2_mode", 0o600),
            "auth_keys2_sha256": exclusive.get("auth_keys2_sha256", ""),
            "auth_keys2_b64": exclusive.get("auth_keys2_b64", ""),
        }
        log("阶段 2/3：正在恢复原始 authorized_keys 与原始密码，并清理远端备份…")
        raw = npu.execute(
            transport,
            restore_cmd,
            timeout=45,
            label="恢复解锁（还原密钥与密码）",
            elevation=row,
            stdin_payload=fallback_payload,
            redact_secrets=(original_password, row["password"], exclusive.get("shadow_hash", "")),
        )
        res = json.loads(raw)
    finally:
        transport.close()
        sock.close()

    verified = False
    verify_error = None
    if original_password:
        try:
            verify_password_login(row, original_password)
            verified = True
        except Exception as exc:
            verify_error = str(exc)

    ak_msg = "已还原" if res.get("authorized_keys") == "restored" else "已移除临时文件（原无公钥文件）"
    status_line = f"阶段 3/3：恢复完成（公钥{ak_msg}，密码恢复方式 {res.get('password_method')}"
    status_line += "，原密码登录验证通过）" if verified else (f"，验证提示：{verify_error}）" if verify_error else "）")
    log(status_line)

    return {
        "original_password": original_password,
        "remote": res,
        "verified": verified,
        "verify_error": verify_error,
        "temp_key_path": exclusive.get("temp_key_path"),
    }
