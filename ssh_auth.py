import os, socket, paramiko
def preferred_auth_key_path(row):
    info = (row or {}).get("exclusive") or {}
    if info:
        for field in ("temp_key_path", "auth_key_path"):
            candidate = info.get(field)
            if candidate and os.path.isfile(candidate):
                return candidate
        return None
    configured = str((row or {}).get("ssh_key_path") or "").strip()
    if configured and os.path.isfile(configured):
        return configured
    return None


def _is_auth_timeout_error(exc):
    return "timeout" in str(exc or "").lower()


def authenticate_transport(transport, user, password, row=None):
    info = (row or {}).get("exclusive") or {}
    is_locked = bool(info)
    skip_pubkey = (not is_locked) and bool(
        (row or {}).get("auto_push_ssh_key") or (row or {}).get("ssh_key_rejected")
    )
    key_path = None if skip_pubkey else preferred_auth_key_path(row)
    if key_path:
        try:
            pkey = _load_private_key(key_path)
            transport.auth_publickey(user, pkey)
            if transport.is_authenticated():
                return "publickey"
        except paramiko.AuthenticationException as exc:
            if _is_auth_timeout_error(exc):
                raise
            if row is not None and not is_locked:
                row["ssh_key_rejected"] = True
            if not transport.is_active():
                raise
        except paramiko.BadAuthenticationType:
            if row is not None and not is_locked:
                row["ssh_key_rejected"] = True
            if not transport.is_active():
                raise
        except paramiko.SSHException as exc:
            if _is_auth_timeout_error(exc) or not transport.is_active():
                raise
        except (TimeoutError, socket.timeout, EOFError, OSError):
            raise
        except Exception:
            if not transport.is_active():
                raise
    transport.auth_password(user, password)
    return "password"


def _load_private_key(key_path):
    loaders = [paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey]
    last_error = None
    for cls in loaders:
        try:
            return cls.from_private_key_file(key_path)
        except paramiko.PasswordRequiredException:
            raise
        except Exception as exc:
            last_error = exc
    raise RuntimeError(f"无法加载本地私钥 {key_path}：{last_error}")


def start_ssh_client(transport, banner_timeout=20, handshake_timeout=25, auth_timeout=30):
    transport.auth_timeout = auth_timeout
    transport.banner_timeout = banner_timeout
    transport.start_client(timeout=handshake_timeout)
    if not transport.is_active():
        saved_exc = getattr(transport, "get_exception", lambda: None)()
        if isinstance(saved_exc, Exception):
            raise saved_exc
        raise EOFError("SSH 握手阶段服务端提前断开连接（服务器高负载或 sshd 并发受限）")
    if not getattr(transport, "initial_kex_done", True):
        raise TimeoutError(f"SSH 握手（Banner/KEX）超过 {handshake_timeout} 秒未完成（服务器高负载或 sshd 响应缓慢）")


