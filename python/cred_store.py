"""
Hardened credential, configuration, and face-database integrity storage using:
  1. Windows DPAPI (CRYPTPROTECT_LOCAL_MACHINE) + Hardware-Bound MachineGuid Entropy
     so encrypted blobs cannot be decrypted on another machine.
  2. HMAC-SHA256 integrity signing for faces.npz to detect unauthorized face tampering.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import hashlib
import hmac
import json
import os
import winreg
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from config import (
    CONFIG_FILE,
    CRED_FILE,
    DEFAULT_CONFIG,
    EMAIL_CRED_FILE,
    EMBEDDINGS_FILE,
    EMBEDDINGS_SIG_FILE,
    INTEGRITY_KEY_FILE,
    ensure_dirs,
)

CRYPTPROTECT_UI_FORBIDDEN = 0x01
CRYPTPROTECT_LOCAL_MACHINE = 0x04

_LEGACY_ENTROPY = b"WinFaceUnlock-2D-DPAPI-Entropy-v1"


def _get_machine_guid() -> str:
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as k:
            val, _ = winreg.QueryValueEx(k, "MachineGuid")
            return str(val).strip()
    except Exception:
        return os.environ.get("COMPUTERNAME", "UNKNOWN-HOST")


def _get_bound_entropy() -> bytes:
    """Machine-bound DPAPI entropy tied to this Windows installation's MachineGuid."""
    guid = _get_machine_guid().encode("utf-8", errors="ignore")
    return hashlib.sha256(_LEGACY_ENTROPY + b"::" + guid).digest()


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


def _dpapi_protect_raw(plaintext: bytes, entropy: bytes) -> bytes:
    in_blob, _in_buf = _make_blob(plaintext)
    entropy_blob, _ent_buf = _make_blob(entropy)
    out_blob = DATA_BLOB()

    flags = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN
    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "WinFaceUnlock Hardened Secret",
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


def _dpapi_unprotect_raw(ciphertext: bytes, entropy: bytes) -> bytes:
    in_blob, _in_buf = _make_blob(ciphertext)
    entropy_blob, _ent_buf = _make_blob(entropy)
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


def dpapi_encrypt(plaintext: bytes) -> bytes:
    """Encrypt using DPAPI LocalMachine + MachineGuid-bound entropy."""
    return _dpapi_protect_raw(plaintext, _get_bound_entropy())


def dpapi_decrypt(ciphertext: bytes) -> bytes:
    """Decrypt with MachineGuid-bound entropy, falling back to legacy v1 entropy for migration."""
    try:
        return _dpapi_unprotect_raw(ciphertext, _get_bound_entropy())
    except OSError:
        return _dpapi_unprotect_raw(ciphertext, _LEGACY_ENTROPY)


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
    ensure_dirs()
    payload = json.dumps(
        {
            "username": username.strip(),
            "password": password,
            "domain": (domain or ".").strip(),
        },
        ensure_ascii=False,
    ).encode("utf-8")
    CRED_FILE.write_bytes(dpapi_encrypt(payload))


def load_credentials() -> Optional[Dict[str, str]]:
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
    ensure_dirs()
    EMAIL_CRED_FILE.write_bytes(dpapi_encrypt(app_password.encode("utf-8")))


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


# --- Face Database Integrity (HMAC-SHA256) ---

def _get_or_create_integrity_key() -> bytes:
    ensure_dirs()
    if INTEGRITY_KEY_FILE.exists():
        raw = INTEGRITY_KEY_FILE.read_bytes()
        if raw:
            return dpapi_decrypt(raw)
    key = os.urandom(32)
    INTEGRITY_KEY_FILE.write_bytes(dpapi_encrypt(key))
    return key


def sign_embeddings_file(path: Path = EMBEDDINGS_FILE, sig_path: Path = EMBEDDINGS_SIG_FILE) -> None:
    """Compute and store HMAC-SHA256 signature for faces.npz."""
    if not path.exists():
        if sig_path.exists():
            sig_path.unlink()
        return
    key = _get_or_create_integrity_key()
    mac = hmac.new(key, path.read_bytes(), hashlib.sha256).hexdigest()
    sig_path.write_text(mac, encoding="utf-8")


def verify_embeddings_integrity(
    path: Path = EMBEDDINGS_FILE,
    sig_path: Path = EMBEDDINGS_SIG_FILE,
    auto_sign_if_missing: bool = False,
) -> Tuple[bool, str]:
    """
    Verify HMAC-SHA256 signature of faces.npz to detect unauthorized tampering.
    Returns (is_valid, message).
    """
    if not path.exists():
        return True, "Chưa có file dữ liệu khuôn mặt."

    if not sig_path.exists():
        if auto_sign_if_missing:
            sign_embeddings_file(path, sig_path)
            return True, "Đã tạo chữ ký toàn vẹn HMAC-SHA256 cho dữ liệu khuôn mặt."
        return False, "Thiếu chữ ký toàn vẹn (faces.npz.sig) — nghi ngờ file khuôn mặt bị thay đổi trái phép!"

    if not INTEGRITY_KEY_FILE.exists():
        return False, "Thiếu khóa toàn vẹn (integrity.key)!"

    try:
        key = _get_or_create_integrity_key()
        expected = hmac.new(key, path.read_bytes(), hashlib.sha256).hexdigest()
        actual = sig_path.read_text(encoding="utf-8").strip()
        if hmac.compare_digest(expected, actual):
            return True, "Toàn vẹn dữ liệu khuôn mặt hợp lệ (HMAC-SHA256)."
        return False, "CẢNH BÁO: File dữ liệu khuôn mặt (faces.npz) đã bị chỉnh sửa hoặc tráo đổi trái phép!"
    except Exception as exc:
        return False, f"Lỗi kiểm tra toàn vẹn dữ liệu khuôn mặt: {exc}"
