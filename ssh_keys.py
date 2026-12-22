import base64
import getpass
import hashlib
import json
import os
import re
import shlex
import socket
import subprocess
import tempfile
from pathlib import Path

import paramiko

import ssh_auth
import npu

SUPPORTED_KEY_TYPES = (
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
)
SUPPORTED_KEY_TYPE_SET = set(SUPPORTED_KEY_TYPES)
KEY_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
PRIVATE_KEY_HEADER_RE = re.compile(
    rb"-----BEGIN (?:OPENSSH|RSA|EC|DSA) PRIVATE KEY-----"
)


def default_ssh_dir():
    return Path.home() / ".ssh"


def key_fingerprint(key_blob):
    raw = base64.b64decode(key_blob.encode("ascii"), validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")


def parse_authorized_key_line(line):
    """Parse an OpenSSH public key or authorized_keys line (including optional leading options).

    Returns a dict with key_type, key_blob, fingerprint, comment, options, raw,
    or None if the line is blank, a comment, or not a recognized SSH public key.
    """
    raw = (line or "").strip()
    if not raw or raw.startswith("#"):
        return None
    # Split respecting quoted option strings (e.g. command="foo bar",from="1.2.3.4" ssh-ed25519 AAAA... comment)
    tokens = []
    idx = 0
    length = len(raw)
    while idx < length:
        while idx < length and raw[idx] in " \t":
            idx += 1
        if idx >= length:
            break
        start = idx
        in_quote = False
        while idx < length:
            ch = raw[idx]
            if ch == "\\" and in_quote and idx + 1 < length:
                idx += 2
                continue
            if ch == '"':
                in_quote = not in_quote
                idx += 1
                continue
            if not in_quote and ch in " \t":
                break
            idx += 1
        tokens.append((start, idx, raw[start:idx]))
    if len(tokens) < 2:
        return None

    type_pos = None
    for i, (_s, _e, tok) in enumerate(tokens):
        if tok in SUPPORTED_KEY_TYPE_SET and i + 1 < len(tokens):
            type_pos = i
            break
    if type_pos is None:
        return None

    key_type = tokens[type_pos][2]
    key_blob = tokens[type_pos + 1][2]
    try:
        fp = key_fingerprint(key_blob)
    except Exception:
        return None

    options = raw[:tokens[type_pos][0]].strip() if type_pos > 0 else ""
    comment = raw[tokens[type_pos + 1][1]:].strip() if type_pos + 1 < len(tokens) else ""
    return {
        "key_type": key_type,
        "key_blob": key_blob,
        "fingerprint": fp,
        "comment": comment,
        "options": options,
        "raw": raw,
    }


def _pubkey_from_pkey(pkey):
    key_type = pkey.get_name()
    key_blob = pkey.get_base64()
    fp = key_fingerprint(key_blob)
    return key_type, key_blob, fp


def validate_private_key_file(path):
    """Validate that a local private key file exists, is readable, and is usable without passphrase."""
    cleaned = str(path or "").strip()
    if not cleaned:
        return {"ok": False, "encrypted": False, "error": "未指定私钥路径"}
    file_path = Path(cleaned)
    if not file_path.is_file():
        return {"ok": False, "encrypted": False, "error": f"找不到私钥文件：{cleaned}"}
    if file_path.suffix.lower() == ".pub":
        return {"ok": False, "encrypted": False, "error": "选择的是 .pub 公钥文件，请选择对应的私钥文件（不含 .pub 后缀）"}
    try:
        pkey = ssh_auth._load_private_key(str(file_path))
    except paramiko.PasswordRequiredException:
        return {
            "ok": False,
            "encrypted": True,
            "error": "该私钥设置了口令保护（passphrase），后台免密监控无法自动解锁；请换用无口令私钥或留空使用密码。",
        }
    except Exception as exc:
        return {"ok": False, "encrypted": False, "error": f"私钥文件无法解析：{exc}"}

    key_type, key_blob, fp = _pubkey_from_pkey(pkey)
    pub_candidate = Path(str(file_path) + ".pub")
    comment = ""
    pub_path = None
    if pub_candidate.is_file():
        try:
            parsed = parse_authorized_key_line(pub_candidate.read_text(encoding="utf-8").splitlines()[0])
            if parsed and parsed["key_type"] == key_type and parsed["key_blob"] == key_blob:
                comment = parsed["comment"]
                pub_path = str(pub_candidate)
        except Exception:
            pass
    pubkey_line = f"{key_type} {key_blob}" + (f" {comment}" if comment else "")
    return {
        "ok": True,
        "encrypted": False,
        "private_key_path": str(file_path),
        "pub_path": pub_path,
        "key_type": key_type,
        "key_blob": key_blob,
        "fingerprint": fp,
        "comment": comment,
        "pubkey_line": pubkey_line,
    }


def list_local_keys(ssh_dir=None):
    """Discover local SSH keys in ~/.ssh (both .pub files and standalone private keys)."""
    directory = Path(ssh_dir) if ssh_dir else default_ssh_dir()
    try:
        if not directory.is_dir():
            return []
        pub_files = list(directory.glob("*.pub"))
        all_entries = list(directory.iterdir())
    except OSError:
        return []
    priority = ("id_ed25519", "id_ecdsa", "id_rsa")

    def sort_key(name):
        stem = name[:-4].lower() if name.lower().endswith(".pub") else name.lower()
        if stem in priority:
            return (0, priority.index(stem), name.lower())
        if "remote" in stem or "server" in stem or "cluster" in stem or "monitor" in stem:
            return (1, 0, name.lower())
        if stem.startswith("id_") and "git" not in stem:
            return (2, 0, name.lower())
        if stem.startswith("id_"):
            return (3, 0, name.lower())
        return (4, 0, name.lower())

    records = []
    seen_private = set()
    seen_pub = set()

    for pub_file in sorted(pub_files, key=lambda p: sort_key(p.name)):
        if not pub_file.is_file():
            continue
        try:
            text = pub_file.read_text(encoding="utf-8").strip()
            lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            if not lines:
                continue
            parsed = parse_authorized_key_line(lines[0])
            if not parsed:
                continue
        except Exception:
            continue

        priv_candidate = pub_file.with_suffix("")
        priv_path = str(priv_candidate) if priv_candidate.is_file() else None
        encrypted = False
        usable_private = False
        if priv_path:
            check = validate_private_key_file(priv_path)
            encrypted = bool(check.get("encrypted"))
            usable_private = bool(check.get("ok"))
            seen_private.add(os.path.normcase(os.path.abspath(priv_path)))
        seen_pub.add(os.path.normcase(os.path.abspath(str(pub_file))))
        records.append({
            "name": priv_candidate.name if priv_path else pub_file.name,
            "pub_name": pub_file.name,
            "pub_path": str(pub_file),
            "private_key_path": priv_path,
            "usable_private": usable_private,
            "encrypted": encrypted,
            "key_type": parsed["key_type"],
            "key_blob": parsed["key_blob"],
            "fingerprint": parsed["fingerprint"],
            "comment": parsed["comment"],
            "content": f"{parsed['key_type']} {parsed['key_blob']}" + (f" {parsed['comment']}" if parsed["comment"] else ""),
        })

    # Also detect standalone private keys without a matching .pub file.
    skip_names = {"known_hosts", "known_hosts.old", "config", "authorized_keys", "authorized_keys2", "environment"}
    for candidate in sorted(all_entries, key=lambda p: sort_key(p.name)):
        if not candidate.is_file():
            continue
        if candidate.name.lower() in skip_names or candidate.suffix.lower() == ".pub":
            continue
        norm = os.path.normcase(os.path.abspath(str(candidate)))
        if norm in seen_private:
            continue
        try:
            head = candidate.read_bytes()[:128]
        except OSError:
            continue
        if not PRIVATE_KEY_HEADER_RE.search(head):
            continue
        check = validate_private_key_file(str(candidate))
        if check.get("ok"):
            records.append({
                "name": candidate.name,
                "pub_name": f"{candidate.name} (仅私钥)",
                "pub_path": None,
                "private_key_path": str(candidate),
                "usable_private": True,
                "encrypted": False,
                "key_type": check["key_type"],
                "key_blob": check["key_blob"],
                "fingerprint": check["fingerprint"],
                "comment": check["comment"],
                "content": check["pubkey_line"],
            })
        elif check.get("encrypted"):
            records.append({
                "name": candidate.name,
                "pub_name": f"{candidate.name} (带口令)",
                "pub_path": None,
                "private_key_path": str(candidate),
                "usable_private": False,
                "encrypted": True,
                "key_type": "",
                "key_blob": "",
                "fingerprint": "",
                "comment": "",
                "content": "",
            })

    records.sort(key=lambda item: sort_key(item["name"]))
    return records


