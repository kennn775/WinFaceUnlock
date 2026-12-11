"""
Simple Named Pipe client helper used by GUI and CLI tests to talk to face_service.py.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from config import PIPE_NAME


def send_pipe_command(command: str) -> str:
    with open(PIPE_NAME, "r+b", buffering=0) as pipe:
        pipe.write((command.strip() + "\n").encode("utf-8"))
        data = pipe.read(4096)
        return data.decode("utf-8", errors="ignore").strip()


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "PING"
    try:
        resp = send_pipe_command(cmd)
        print(resp)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
