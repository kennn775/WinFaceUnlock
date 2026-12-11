r"""
Background Face Unlock Named Pipe Service for Windows.
Listens on \\.\pipe\WinFaceUnlockPipe and responds to requests from the
Windows Credential Provider DLL (LogonUI.exe) and the management GUI.

Protocol (UTF-8, newline-terminated):
  Request:  PING
  Response: PONG

  Request:  STATUS
  Response: STATUS\t<enabled>\t<enrolled_count>\t<has_creds>\t<username>

  Request:  TEST_SCAN
  Response: MATCH\t<score>\t<message>   |   FAIL\t<message>

  Request:  SCAN
  Response: MATCH\t<domain>\t<username>\t<password>   |   FAIL\t<message>
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import logging
import signal
import sys
import threading
import time
from pathlib import Path

# Ensure sibling imports work regardless of CWD
sys.path.insert(0, str(Path(__file__).resolve().parent))

from config import LOG_FILE, PIPE_NAME, ensure_dirs
from cred_store import load_config, load_credentials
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

# Allow SYSTEM (LogonUI), Built-in Administrators, and Authenticated Users (GUI test)
PIPE_SDDL = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)"


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", wintypes.LPVOID),
        ("bInheritHandle", wintypes.BOOL),
    ]


_kernel32 = ctypes.windll.kernel32
_advapi32 = ctypes.windll.advapi32

_advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.LPVOID),
    ctypes.POINTER(wintypes.ULONG),
]
_advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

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
        cfg = load_config()
        self.engine = FaceEngine2D(cosine_threshold=float(cfg.get("cosine_threshold", 0.40)))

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

    def _handle_command(self, cmd: str) -> str:
        cmd = cmd.strip().upper()
        self.logger.info("Received command: %s", cmd)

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
            return f"STATUS\t{enabled}\t{count}\t{has_c}\t{user}"

        if cmd in ("SCAN", "TEST_SCAN"):
            if not self.scan_lock.acquire(blocking=False):
                return "FAIL\tĐang có một phiên quét khuôn mặt khác đang chạy"
            try:
                cfg = load_config()
                if not cfg.get("enabled", True) and cmd == "SCAN":
                    return "FAIL\tTính năng mở khóa khuôn mặt đang tắt"

                self.engine.cosine_threshold = float(cfg.get("cosine_threshold", 0.40))
                res = self.engine.scan_webcam_for_match(
                    camera_index=int(cfg.get("camera_index", 0)),
                    timeout_sec=float(cfg.get("scan_timeout_sec", 8.0)),
                    required_consecutive=int(cfg.get("required_consecutive_matches", 2)),
                )
                self.logger.info(
                    "Scan finished: matched=%s score=%.3f msg=%s",
                    res.matched,
                    res.score,
                    res.message,
                )
                if not res.matched:
                    return f"FAIL\t{res.message}"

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
                request = buf.raw[: bytes_read.value].decode("utf-8", errors="ignore")
                response = self._handle_command(request) + "\n"
                resp_bytes = response.encode("utf-8")
                written = wintypes.DWORD(0)
                _kernel32.WriteFile(
                    handle, resp_bytes, len(resp_bytes), ctypes.byref(written), None
                )
                _kernel32.FlushFileBuffers(handle)
        except Exception:
            self.logger.exception("Error serving pipe client")
        finally:
            _kernel32.DisconnectNamedPipe(handle)
            _kernel32.CloseHandle(handle)
            _kernel32.LocalFree(sd)

    def run_forever(self) -> None:
        self.logger.info("WinFaceUnlock Service starting on %s", PIPE_NAME)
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
