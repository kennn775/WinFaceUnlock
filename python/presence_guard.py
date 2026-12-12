"""
WinFaceUnlock Presence Guard (Auto-Lock on Absence).
Runs silently in the active Windows User Session so it can invoke LockWorkStation()
when the enrolled user steps away from the desk for longer than `auto_lock_absence_sec`.

Smart safeguards:
  - Skips checks when Windows is already locked (never competes with LogonUI webcam scan).
  - Skips checks if the webcam is busy (e.g., Zoom / Meet / Teams / GUI preview).
  - Only opens the webcam briefly every `auto_lock_check_interval_sec` (default 5s)
    and releases it immediately.
"""

from __future__ import annotations

import ctypes
import logging
import sys
import time
from pathlib import Path

import cv2

sys.path.insert(0, str(Path(__file__).resolve().parent))

from config import DATA_DIR, ensure_dirs
from cred_store import load_config
from face_engine import FaceEngine2D

_user32 = ctypes.windll.user32
DESKTOP_READOBJECTS = 0x0001


def is_workstation_locked() -> bool:
    """Return True if the interactive user desktop is currently locked (Winlogon active)."""
    h_desk = _user32.OpenInputDesktop(0, False, DESKTOP_READOBJECTS)
    if not h_desk:
        return True
    _user32.CloseDesktop(h_desk)
    return False


def lock_workstation() -> None:
    _user32.LockWorkStation()


def setup_logger() -> logging.Logger:
    ensure_dirs()
    logger = logging.getLogger("WinFacePresenceGuard")
    logger.setLevel(logging.INFO)
    fh = logging.FileHandler(str(DATA_DIR / "presence_guard.log"), encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    logger.addHandler(fh)
    return logger


def run_presence_guard() -> None:
    logger = setup_logger()
    logger.info("WinFaceUnlock Presence Guard started.")

    engine: FaceEngine2D | None = None
    last_seen = time.monotonic()

    while True:
        cfg = load_config()
        enabled = bool(cfg.get("auto_lock_enabled", False))
        interval = max(3.0, float(cfg.get("auto_lock_check_interval_sec", 5.0)))
        absence_limit = max(15.0, float(cfg.get("auto_lock_absence_sec", 60.0)))

        if not enabled:
            last_seen = time.monotonic()
            time.sleep(5.0)
            continue

        if is_workstation_locked():
            # Already locked: reset timer and do not touch webcam
            last_seen = time.monotonic()
            time.sleep(interval)
            continue

        if engine is None:
            try:
                engine = FaceEngine2D(
                    cosine_threshold=float(cfg.get("cosine_threshold", 0.45)),
                    fas_threshold=float(cfg.get("fas_threshold", 0.65)),
                )
            except Exception as exc:
                logger.error("Failed to init FaceEngine2D: %s", exc)
                time.sleep(10.0)
                continue

        engine.reload_embeddings(auto_sign_if_missing=False)
        if not engine.integrity_ok or engine.enrolled_count() == 0:
            last_seen = time.monotonic()
            time.sleep(interval)
            continue

        cam_idx = int(cfg.get("camera_index", 0))
        cap = cv2.VideoCapture(cam_idx, cv2.CAP_DSHOW)
        if not cap.isOpened():
            # Camera is likely busy in Zoom/Teams/GUI -> treat user as present
            last_seen = time.monotonic()
            time.sleep(interval)
            continue

        user_present = False
        try:
            cap.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
            cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
            for _ in range(3):
                ok, frame = cap.read()
                if not ok or frame is None:
                    continue
                frame = cv2.flip(frame, 1)
                face = engine.detect_largest_face(frame)
                if face is not None:
                    score = engine.score_face(frame, face)
                    # Slightly relaxed threshold while casually sitting at desk
                    if score >= max(0.32, float(cfg.get("cosine_threshold", 0.45)) - 0.08):
                        user_present = True
                        break
        finally:
            cap.release()

        now = time.monotonic()
        if user_present:
            last_seen = now
        elif (now - last_seen) >= absence_limit:
            logger.info(
                "User absent for %.1fs (>= %.1fs). Locking workstation.",
                now - last_seen,
                absence_limit,
            )
            lock_workstation()
            last_seen = time.monotonic()
            time.sleep(10.0)
            continue

        time.sleep(interval)


if __name__ == "__main__":
    run_presence_guard()
