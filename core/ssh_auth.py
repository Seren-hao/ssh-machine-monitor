import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
from datetime import datetime

import paramiko
from core import npu, ssh_transport
from core.ssh_transport import (
    is_auth_timeout_error as _is_auth_timeout_error,
    load_private_key as _load_private_key,
    preferred_auth_key_path,
    start_ssh_client,
)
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


def list_local_pubkeys(ssh_dir=None):
    directory = Path(ssh_dir) if ssh_dir else (Path.home() / ".ssh")
    try:
        if not directory.is_dir():
            return []
        pub_candidates = list(directory.glob("*.pub"))
    except OSError:
        return []
    priority = ("id_ed25519.pub", "id_ecdsa.pub", "id_rsa.pub")

    def sort_key(path):
        name = path.name.lower()
        if name in priority:
            return (0, priority.index(name), name)
        if "remote" in name or "server" in name:
            return (1, 0, name)
        if name.startswith("id_") and "git" not in name:
            return (2, 0, name)
        if name.startswith("id_"):
            return (3, 0, name)
        return (4, 0, name)

    results = []
    for candidate in sorted(pub_candidates, key=sort_key):
        if not candidate.is_file():
            continue
        try:
            content = candidate.read_text(encoding="utf-8").strip()
            validate_public_keys(content)
        except Exception:
            continue
        private_candidate = candidate.with_suffix("")
        results.append({
            "path": str(candidate),
            "name": candidate.name,
            "content": content,
            "private_key_path": str(private_candidate) if private_candidate.is_file() else None,
        })
    return results


def detect_default_local_pubkey(ssh_dir=None):
    keys = list_local_pubkeys(ssh_dir=ssh_dir)
    if not keys:
        return None, ""
    return keys[0]["path"], keys[0]["content"]


def find_matching_private_key(public_keys_text, ssh_dir=None):
    try:
        normalized = validate_public_keys(public_keys_text)
    except Exception:
        return None
    wanted = {tuple(line.split()[:2]) for line in normalized.splitlines() if line.strip()}
    for item in list_local_pubkeys(ssh_dir=ssh_dir):
        if not item.get("private_key_path"):
            continue
        for line in item["content"].splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and (parts[0], parts[1]) in wanted:
                return item["private_key_path"]
    return None


def default_keys_dir():
    from core import storage
    return storage.app_data_dir() / "exclusive_keys"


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
    if os.name != "nt":
        try:
            os.chmod(target_dir, 0o700)
        except OSError:
            pass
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


def authenticate_transport(transport, user, password, row=None):
    return ssh_transport.authenticate_transport(
        transport, user, password, row=row, key_loader=_load_private_key
    )


def _open_transport(row, password=None, key_path=None, prefer_row_key=False, retries=None, on_retry=None):
    kwargs = dict(
        password=password,
        key_path=key_path,
        prefer_row_key=prefer_row_key,
        key_loader=_load_private_key,
    )
    if retries is not None:
        kwargs["retries"] = retries
    if on_retry is not None:
        kwargs["on_retry"] = on_retry
    return ssh_transport.open_transport(row, **kwargs)


def verify_password_login(row, password):
    sock, transport = _open_transport(row, password=password)
    try:
        return True
    finally:
        transport.close()
        sock.close()


def verify_pubkey_login(row, key_path):
    sock, transport = _open_transport(row, key_path=key_path)
    try:
        return True
    finally:
        transport.close()
        sock.close()
