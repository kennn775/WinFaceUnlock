"""
Secure credential & configuration storage using Windows DPAPI (CryptProtectData).
Uses CRYPTPROTECT_LOCAL_MACHINE so both the user GUI and the SYSTEM Lock Screen service
can encrypt/decrypt credentials on this machine without storing plaintext passwords.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import json
from typing import Any, Dict, Optional

from config import CONFIG_FILE, CRED_FILE, DEFAULT_CONFIG, EMAIL_CRED_FILE, ensure_dirs

CRYPTPROTECT_UI_FORBIDDEN = 0x01
CRYPTPROTECT_LOCAL_MACHINE = 0x04

# Application-specific entropy added to DPAPI encryption
_ENTROPY = b"WinFaceUnlock-2D-DPAPI-Entropy-v1"


class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


_crypt32 = ctypes.windll.crypt32
_kernel32 = ctypes.windll.kernel32


def _make_blob(data: bytes) -> tuple[DATA_BLOB, ctypes.Array]:
    buf = (ctypes.c_byte * len(data)).from_buffer_copy(data)
    blob = DATA_BLOB(len(data), buf)
    return blob, buf


def dpapi_encrypt(plaintext: bytes) -> bytes:
    in_blob, _in_buf = _make_blob(plaintext)
    entropy_blob, _ent_buf = _make_blob(_ENTROPY)
    out_blob = DATA_BLOB()

    flags = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN
    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "WinFaceUnlock Credentials",
        ctypes.byref(entropy_blob),
        None,
        None,
        flags,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = ctypes.GetLastError()
        raise OSError(f"CryptProtectData failed with error code {err}")

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


def dpapi_decrypt(ciphertext: bytes) -> bytes:
    in_blob, _in_buf = _make_blob(ciphertext)
    entropy_blob, _ent_buf = _make_blob(_ENTROPY)
    out_blob = DATA_BLOB()

    flags = CRYPTPROTECT_UI_FORBIDDEN
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(entropy_blob),
        None,
        None,
        flags,
        ctypes.byref(out_blob),
    )
    if not ok:
        err = ctypes.GetLastError()
        raise OSError(f"CryptUnprotectData failed with error code {err}")

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


def load_config() -> Dict[str, Any]:
    ensure_dirs()
    cfg = dict(DEFAULT_CONFIG)
    if CONFIG_FILE.exists():
        try:
            loaded = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                cfg.update(loaded)
        except Exception:
            pass
    return cfg


def save_config(cfg: Dict[str, Any]) -> None:
    ensure_dirs()
    merged = dict(DEFAULT_CONFIG)
    merged.update(cfg)
    CONFIG_FILE.write_text(
        json.dumps(merged, indent=2, ensure_ascii=False), encoding="utf-8"
    )


def save_credentials(username: str, password: str, domain: str = ".") -> None:
    """Encrypt and save Windows logon credentials using DPAPI."""
    ensure_dirs()
    payload = json.dumps(
        {
            "username": username.strip(),
            "password": password,
            "domain": (domain or ".").strip(),
        },
        ensure_ascii=False,
    ).encode("utf-8")
    encrypted = dpapi_encrypt(payload)
    CRED_FILE.write_bytes(encrypted)


def load_credentials() -> Optional[Dict[str, str]]:
    """Decrypt and return saved Windows logon credentials, or None if not set."""
    if not CRED_FILE.exists():
        return None
    encrypted = CRED_FILE.read_bytes()
    if not encrypted:
        return None
    raw = dpapi_decrypt(encrypted)
    data = json.loads(raw.decode("utf-8"))
    if not data.get("username"):
        return None
    return {
        "username": str(data.get("username", "")),
        "password": str(data.get("password", "")),
        "domain": str(data.get("domain", ".") or "."),
    }


def has_credentials() -> bool:
    try:
        creds = load_credentials()
        return creds is not None and bool(creds.get("username"))
    except Exception:
        return False


def clear_credentials() -> None:
    if CRED_FILE.exists():
        CRED_FILE.unlink()


def save_email_password(app_password: str) -> None:
    """Encrypt and save SMTP App Password using Windows DPAPI (LocalMachine)."""
    ensure_dirs()
    encrypted = dpapi_encrypt(app_password.encode("utf-8"))
    EMAIL_CRED_FILE.write_bytes(encrypted)


def load_email_password() -> Optional[str]:
    if not EMAIL_CRED_FILE.exists():
        return None
    encrypted = EMAIL_CRED_FILE.read_bytes()
    if not encrypted:
        return None
    return dpapi_decrypt(encrypted).decode("utf-8")


def has_email_password() -> bool:
    try:
        pwd = load_email_password()
        return bool(pwd)
    except Exception:
        return False


def clear_email_password() -> None:
    if EMAIL_CRED_FILE.exists():
        EMAIL_CRED_FILE.unlink()
