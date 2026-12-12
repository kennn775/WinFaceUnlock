"""
Named Pipe client helper used by GUI and CLI tests to talk to face_service.py.
Supports streaming PROGRESS lines before the final MATCH/FAIL response.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Callable, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from config import PIPE_NAME


def send_pipe_command(
    command: str,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> str:
    with open(PIPE_NAME, "r+b", buffering=0) as pipe:
        pipe.write((command.strip() + "\n").encode("utf-8"))
        buffer = b""
        while True:
            chunk = pipe.read(4096)
            if not chunk:
                break
            buffer += chunk
            while b"\n" in buffer:
                line_bytes, buffer = buffer.split(b"\n", 1)
                line = line_bytes.decode("utf-8", errors="ignore").strip()
                if not line:
                    continue
                if line.startswith("PROGRESS\t"):
                    if progress_cb:
                        progress_cb(line.split("\t", 1)[1])
                    continue
                return line
        return buffer.decode("utf-8", errors="ignore").strip()


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "PING"
    try:
        resp = send_pipe_command(cmd, progress_cb=lambda m: print("[PROGRESS]", m))
        print(resp)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
