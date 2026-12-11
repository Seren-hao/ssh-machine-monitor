import base64
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import tempfile


class Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]


def protect(data, decrypt=False):
    buffer = ctypes.create_string_buffer(data)
    source = Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte)))
    result = Blob()
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    function = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    function.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p,
                         ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
                         ctypes.POINTER(Blob)]
    function.restype = wintypes.BOOL
    if not function(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
        raise ctypes.WinError(ctypes.get_last_error())
    kernel = ctypes.WinDLL("kernel32")
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        kernel.LocalFree(result.data)


def config_path():
    return Path(os.environ["LOCALAPPDATA"]) / "MachineMonitor" / "machines.json"


def save(rows, path=None):
    path = path or config_path()
    data = []
    for row in rows:
        item = dict(target=row["target"], key=row["key"], paused=row.get("paused", False), failures=row.get("failures", 0),
                    proc_password_failed=row.get("proc_password_failed", False),
                    password=base64.b64encode(protect(row["password"].encode())).decode())
        if row.get("exclusive"):
            encoded = json.dumps(row["exclusive"], ensure_ascii=False).encode("utf-8")
            item["exclusive"] = base64.b64encode(protect(encoded)).decode()
        data.append(item)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(data, stream, ensure_ascii=False)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def load(path=None):
    path = path or config_path()
    if not path.exists():
        return []
    rows = json.loads(path.read_text(encoding="utf-8"))
    for row in rows:
        ip, port, user = row["target"]
        import ipaddress
        ipaddress.ip_address(ip)
        if not isinstance(port, int) or not 1 <= port <= 65535 or not isinstance(user, str):
            raise ValueError("保存的机器信息无效")
        row["target"] = (ip, port, user)
        row["password"] = protect(base64.b64decode(row["password"]), decrypt=True).decode()
        if row.get("exclusive"):
            decoded = protect(base64.b64decode(row["exclusive"]), decrypt=True).decode("utf-8")
            row["exclusive"] = json.loads(decoded)
        else:
            row["exclusive"] = None
        row.pop("sudo_mode", None)
        row.pop("sudo_password", None)
        row["paused"] = bool(row.get("paused", False))
        row["failures"] = max(0, int(row.get("failures", 0)))
        row["due"] = float("inf") if row["paused"] else 0
    return rows
