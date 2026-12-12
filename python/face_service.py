r"""
Hardened Background Face Unlock Named Pipe Service for Windows.
Listens on \\.\pipe\WinFaceUnlockPipe and responds to requests from the
Windows Credential Provider DLL (LogonUI.exe) and the management GUI.

Security features:
  1. SYSTEM-only enforcement on `SCAN`: verifies the connected pipe client's
     Windows Token SID via ImpersonateNamedPipeClient + GetTokenInformation.
     Only NT AUTHORITY\SYSTEM (S-1-5-18, i.e. LogonUI.exe) can receive decrypted
     credentials. Non-SYSTEM callers are rejected and logged.
  2. Active 3D Head-Turn Liveness + Passive Anti-Spoofing (streamed to Lock Screen).
  3. Brute-force Lockout (cooldown after N consecutive failed attempts).
  4. Security Audit Log + Intruder Snapshot saving on failed/spoof attempts.

Protocol (UTF-8, newline-terminated; SCAN / TEST_SCAN may stream PROGRESS lines first):
  Request:  PING
  Response: PONG

  Request:  STATUS
  Response: STATUS\t<enabled>\t<enrolled_count>\t<has_creds>\t<username>\t<security_level>

  Request:  TEST_SCAN
  Response: [PROGRESS\t<msg>\n]... MATCH\t<score>\t<message>   |   FAIL\t<message>

  Request:  SCAN   (SYSTEM-only)
  Response: [PROGRESS\t<msg>\n]... MATCH\t<domain>\t<username>\t<password>   |   FAIL\t<message>
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import datetime
import logging
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Optional

import cv2

sys.path.insert(0, str(Path(__file__).resolve().parent))

from config import AUDIT_LOG_FILE, INTRUDER_DIR, LOG_FILE, PIPE_NAME, ensure_dirs
from cred_store import load_config, load_credentials
from email_alert import send_security_alert_async
from face_engine import FaceEngine2D

# Win32 Constants
PIPE_ACCESS_DUPLEX = 0x00000003
PIPE_TYPE_BYTE = 0x00000000
PIPE_READMODE_BYTE = 0x00000000
PIPE_WAIT = 0x00000000
PIPE_UNLIMITED_INSTANCES = 255
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
ERROR_PIPE_CONNECTED = 535
SDDL_REVISION_1 = 1
TOKEN_QUERY = 0x0008
TOKEN_USER_CLASS = 1
SYSTEM_SID = "S-1-5-18"

# Allow SYSTEM (LogonUI), Built-in Administrators, and Authenticated Users (for PING/STATUS/TEST_SCAN)
PIPE_SDDL = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)"


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", wintypes.LPVOID),
        ("bInheritHandle", wintypes.BOOL),
    ]


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Sid", wintypes.LPVOID),
        ("Attributes", wintypes.DWORD),
    ]


class TOKEN_USER(ctypes.Structure):
    _fields_ = [("User", SID_AND_ATTRIBUTES)]


_kernel32 = ctypes.windll.kernel32
_advapi32 = ctypes.windll.advapi32

_advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.LPVOID),
    ctypes.POINTER(wintypes.ULONG),
]
_advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

_advapi32.ImpersonateNamedPipeClient.argtypes = [wintypes.HANDLE]
_advapi32.ImpersonateNamedPipeClient.restype = wintypes.BOOL

_advapi32.RevertToSelf.argtypes = []
_advapi32.RevertToSelf.restype = wintypes.BOOL

_advapi32.OpenThreadToken.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.BOOL,
    ctypes.POINTER(wintypes.HANDLE),
]
_advapi32.OpenThreadToken.restype = wintypes.BOOL

_advapi32.GetTokenInformation.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.LPVOID,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
_advapi32.GetTokenInformation.restype = wintypes.BOOL

_advapi32.ConvertSidToStringSidW.argtypes = [
    wintypes.LPVOID,
    ctypes.POINTER(wintypes.LPWSTR),
]
_advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

_kernel32.GetCurrentThread.argtypes = []
_kernel32.GetCurrentThread.restype = wintypes.HANDLE

_kernel32.CreateNamedPipeW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.DWORD,
    ctypes.POINTER(SECURITY_ATTRIBUTES),
]
_kernel32.CreateNamedPipeW.restype = wintypes.HANDLE

_kernel32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, wintypes.LPVOID]
_kernel32.ConnectNamedPipe.restype = wintypes.BOOL

_kernel32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
_kernel32.DisconnectNamedPipe.restype = wintypes.BOOL

_kernel32.ReadFile.argtypes = [
    wintypes.HANDLE,
    wintypes.LPVOID,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
    wintypes.LPVOID,
]
_kernel32.ReadFile.restype = wintypes.BOOL

_kernel32.WriteFile.argtypes = [
    wintypes.HANDLE,
    wintypes.LPCVOID,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
    wintypes.LPVOID,
]
_kernel32.WriteFile.restype = wintypes.BOOL

_kernel32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
_kernel32.FlushFileBuffers.restype = wintypes.BOOL

_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL

_kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
_kernel32.LocalFree.restype = wintypes.HLOCAL


def get_pipe_client_sid(pipe_handle: int) -> Optional[str]:
    """Identify the Windows SID of the connected Named Pipe client."""
    if not _advapi32.ImpersonateNamedPipeClient(pipe_handle):
        return None
    h_token = wintypes.HANDLE()
    try:
        ok = _advapi32.OpenThreadToken(
            _kernel32.GetCurrentThread(),
            TOKEN_QUERY,
            True,
            ctypes.byref(h_token),
        )
        if not ok:
            return None
        try:
            needed = wintypes.DWORD(0)
            _advapi32.GetTokenInformation(
                h_token, TOKEN_USER_CLASS, None, 0, ctypes.byref(needed)
            )
            if needed.value == 0:
                return None
            buf = ctypes.create_string_buffer(needed.value)
            if not _advapi32.GetTokenInformation(
                h_token, TOKEN_USER_CLASS, buf, needed.value, ctypes.byref(needed)
            ):
                return None
            token_user = ctypes.cast(buf, ctypes.POINTER(TOKEN_USER)).contents
            str_sid = wintypes.LPWSTR()
            if not _advapi32.ConvertSidToStringSidW(
                token_user.User.Sid, ctypes.byref(str_sid)
            ):
                return None
            try:
                return str_sid.value
            finally:
                _kernel32.LocalFree(str_sid)
        finally:
            _kernel32.CloseHandle(h_token)
    finally:
        _advapi32.RevertToSelf()


def write_audit(event: str) -> None:
    try:
        ensure_dirs()
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(AUDIT_LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"[{ts}] {event}\n")
    except Exception:
        pass


def save_intruder_snapshot(frame_bgr, reason: str, prefix: str = "failed") -> Optional[Path]:
    if frame_bgr is None:
        return None
    try:
        ensure_dirs()
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = INTRUDER_DIR / f"{prefix}_{ts}.jpg"
        cv2.imwrite(str(out_path), frame_bgr)
        # Keep only the latest 30 snapshots to avoid filling disk
        snaps = sorted(INTRUDER_DIR.glob("*.jpg"), key=lambda p: p.stat().st_mtime)
        for old in snaps[:-30]:
            try:
                old.unlink()
            except Exception:
                pass
        write_audit(f"INTRUDER_SNAPSHOT saved={out_path.name} reason={reason}")
        return out_path
    except Exception:
        return None


def setup_logging() -> logging.Logger:
    ensure_dirs()
    logger = logging.getLogger("WinFaceService")
    logger.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")

    fh = logging.FileHandler(str(LOG_FILE), encoding="utf-8")
    fh.setFormatter(fmt)
    logger.addHandler(fh)

    if sys.stdout is not None:
        sh = logging.StreamHandler(sys.stdout)
        sh.setFormatter(fmt)
        logger.addHandler(sh)
    return logger


class FaceUnlockService:
    def __init__(self, logger: logging.Logger) -> None:
        self.logger = logger
        self.stop_event = threading.Event()
        self.scan_lock = threading.Lock()
        self.failed_attempts = 0
        self.lockout_until = 0.0
        cfg = load_config()
        self.engine = FaceEngine2D(
            cosine_threshold=float(cfg.get("cosine_threshold", 0.45))
        )

    def _create_pipe(self) -> tuple[int, wintypes.LPVOID]:
        sd = wintypes.LPVOID()
        ok = _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PIPE_SDDL, SDDL_REVISION_1, ctypes.byref(sd), None
        )
        if not ok:
            raise OSError(f"Failed to build SecurityDescriptor: {ctypes.GetLastError()}")

        sa = SECURITY_ATTRIBUTES()
        sa.nLength = ctypes.sizeof(SECURITY_ATTRIBUTES)
        sa.lpSecurityDescriptor = sd
        sa.bInheritHandle = False

        handle = _kernel32.CreateNamedPipeW(
            PIPE_NAME,
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            4096,
            4096,
            0,
            ctypes.byref(sa),
        )
        if handle == INVALID_HANDLE_VALUE:
            _kernel32.LocalFree(sd)
            raise OSError(f"CreateNamedPipeW failed: {ctypes.GetLastError()}")
        return handle, sd

    def _send_line(self, handle: int, line: str) -> None:
        data = (line.replace("\r", "").replace("\n", " ") + "\n").encode("utf-8")
        written = wintypes.DWORD(0)
        _kernel32.WriteFile(handle, data, len(data), ctypes.byref(written), None)
        _kernel32.FlushFileBuffers(handle)

    def _handle_command(
        self,
        cmd: str,
        client_sid: Optional[str],
        send_progress: Callable[[str], None],
    ) -> str:
        cmd = cmd.strip().upper()
        self.logger.info("Received command: %s (client_sid=%s)", cmd, client_sid)

        if cmd == "PING":
            return "PONG"

        if cmd == "STATUS":
            cfg = load_config()
            self.engine.reload_embeddings()
            creds = None
            try:
                creds = load_credentials()
            except Exception as exc:
                self.logger.warning("Failed to load credentials: %s", exc)
            enabled = "1" if cfg.get("enabled", True) else "0"
            count = str(self.engine.enrolled_count())
            has_c = "1" if creds else "0"
            user = creds["username"] if creds else ""
            sec_level = str(cfg.get("security_level", "high"))
            return f"STATUS\t{enabled}\t{count}\t{has_c}\t{user}\t{sec_level}"

        if cmd in ("SCAN", "TEST_SCAN"):
            # Security Gate 1: Only NT AUTHORITY\SYSTEM (LogonUI.exe) may call SCAN
            if cmd == "SCAN" and client_sid != SYSTEM_SID:
                msg = (
                    f"UNAUTHORIZED_SCAN blocked from client_sid={client_sid} "
                    "(expected SYSTEM S-1-5-18)"
                )
                self.logger.warning(msg)
                write_audit(msg)
                return "FAIL\tTừ chối truy cập: lệnh SCAN chỉ dành cho tiến trình hệ thống Windows"

            # Security Gate 2: Brute-force Lockout check
            now = time.monotonic()
            if cmd == "SCAN" and now < self.lockout_until:
                remain = int(self.lockout_until - now) + 1
                return f"FAIL\tTạm khóa mở khóa khuôn mặt ({remain}s) do thử sai nhiều lần. Hãy dùng mật khẩu."

            if not self.scan_lock.acquire(blocking=False):
                return "FAIL\tĐang có một phiên quét khuôn mặt khác đang chạy"
            try:
                cfg = load_config()
                if not cfg.get("enabled", True) and cmd == "SCAN":
                    return "FAIL\tTính năng mở khóa khuôn mặt đang tắt"

                sec_level = str(cfg.get("security_level", "high"))
                self.engine.cosine_threshold = float(cfg.get("cosine_threshold", 0.45))

                res = self.engine.scan_webcam_for_match(
                    camera_index=int(cfg.get("camera_index", 0)),
                    timeout_sec=float(cfg.get("scan_timeout_sec", 12.0)),
                    required_consecutive=int(cfg.get("required_consecutive_matches", 2)),
                    security_level=sec_level,
                    fas_threshold=float(cfg.get("fas_threshold", 0.65)),
                    progress_cb=send_progress,
                )
                self.logger.info(
                    "Scan finished: cmd=%s level=%s matched=%s score=%.3f spoof=%s msg=%s",
                    cmd,
                    sec_level,
                    res.matched,
                    res.score,
                    res.spoof_suspected,
                    res.message,
                )

                if not res.matched:
                    saved_img = None
                    if cfg.get("save_intruder_photo", True) and res.snapshot_bgr is not None:
                        prefix = "spoof" if res.spoof_suspected else "failed"
                        saved_img = save_intruder_snapshot(res.snapshot_bgr, res.message, prefix=prefix)

                    if res.spoof_suspected:
                        write_audit(
                            f"SPOOF_DETECTED cmd={cmd} score={res.score:.3f} "
                            f"fas_real={res.fas_real_prob:.3f} msg={res.message}"
                        )
                        send_security_alert_async(reason=res.message, image_path=saved_img)

                    if cmd == "SCAN":
                        self.failed_attempts += 1
                        write_audit(
                            f"UNLOCK_FAILED attempt={self.failed_attempts} "
                            f"score={res.score:.3f} spoof={res.spoof_suspected} msg={res.message}"
                        )
                        max_fail = int(cfg.get("max_failed_attempts", 5))
                        lock_sec = int(cfg.get("lockout_seconds", 60))
                        if self.failed_attempts >= max_fail:
                            self.lockout_until = time.monotonic() + lock_sec
                            self.failed_attempts = 0
                            write_audit(f"LOCKOUT_TRIGGERED duration={lock_sec}s")
                            return (
                                f"FAIL\tĐã tạm khóa Face Unlock {lock_sec}s do thử sai {max_fail} lần. "
                                "Hãy dùng mật khẩu."
                            )
                    return f"FAIL\t{res.message}"

                # Matched! Reset failure counter
                if cmd == "SCAN":
                    self.failed_attempts = 0
                    self.lockout_until = 0.0
                    write_audit(f"UNLOCK_SUCCESS level={sec_level} score={res.score:.3f}")

                if cmd == "TEST_SCAN":
                    return f"MATCH\t{res.score:.3f}\t{res.message}"

                creds = load_credentials()
                if not creds or not creds.get("username"):
                    return "FAIL\tChưa cấu hình tài khoản/mật khẩu Windows trong ứng dụng"

                domain = creds.get("domain", ".").replace("\t", "").replace("\n", "")
                username = creds["username"].replace("\t", "").replace("\n", "")
                password = creds["password"].replace("\t", "").replace("\n", "")
                return f"MATCH\t{domain}\t{username}\t{password}"
            except Exception as exc:
                self.logger.exception("Error during %s", cmd)
                return f"FAIL\tLỗi xử lý: {exc}"
            finally:
                self.scan_lock.release()

        return f"FAIL\tLệnh không hợp lệ: {cmd}"

    def _serve_client(self, handle: int, sd: wintypes.LPVOID) -> None:
        try:
            buf = ctypes.create_string_buffer(1024)
            bytes_read = wintypes.DWORD(0)
            ok = _kernel32.ReadFile(
                handle, buf, 1024, ctypes.byref(bytes_read), None
            )
            if ok and bytes_read.value > 0:
                client_sid = get_pipe_client_sid(handle)
                request = buf.raw[: bytes_read.value].decode("utf-8", errors="ignore")

                def send_progress(msg: str) -> None:
                    self._send_line(handle, f"PROGRESS\t{msg}")

                response = self._handle_command(request, client_sid, send_progress)
                self._send_line(handle, response)
        except Exception:
            self.logger.exception("Error serving pipe client")
        finally:
            _kernel32.DisconnectNamedPipe(handle)
            _kernel32.CloseHandle(handle)
            _kernel32.LocalFree(sd)

    def run_forever(self) -> None:
        self.logger.info("WinFaceUnlock Hardened Service starting on %s", PIPE_NAME)
        while not self.stop_event.is_set():
            try:
                handle, sd = self._create_pipe()
            except OSError as exc:
                self.logger.error("Pipe creation error: %s", exc)
                time.sleep(2.0)
                continue

            connected = _kernel32.ConnectNamedPipe(handle, None)
            if not connected:
                err = ctypes.GetLastError()
                if err != ERROR_PIPE_CONNECTED:
                    _kernel32.CloseHandle(handle)
                    _kernel32.LocalFree(sd)
                    time.sleep(0.2)
                    continue

            t = threading.Thread(
                target=self._serve_client, args=(handle, sd), daemon=True
            )
            t.start()

        self.logger.info("WinFaceUnlock Service stopped.")


def main() -> None:
    logger = setup_logging()
    service = FaceUnlockService(logger)

    def _sig_handler(signum, frame):
        logger.info("Signal %s received, stopping...", signum)
        service.stop_event.set()
        sys.exit(0)

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)
    service.run_forever()


if __name__ == "__main__":
    main()
