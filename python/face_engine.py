"""
2D Face Recognition Engine using OpenCV YuNet (detector) + SFace (recognizer),
enhanced with Active 3D Head-Turn Liveness & Passive Anti-Spoofing.
Works with any standard 2D RGB webcam on Windows.
"""

from __future__ import annotations

import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional, Tuple

import cv2
import numpy as np

from config import (
    EMBEDDINGS_FILE,
    SFACE_MODEL_PATH,
    SFACE_URL,
    YUNET_MODEL_PATH,
    YUNET_URL,
    ensure_dirs,
)
from liveness import ActiveLivenessSession, check_passive_spoof, compute_pose_metrics


@dataclass
class FaceMatchResult:
    matched: bool
    score: float
    bbox: Optional[Tuple[int, int, int, int]] = None
    message: str = ""
    spoof_suspected: bool = False
    snapshot_bgr: Optional[np.ndarray] = None


def ensure_models(progress_cb=None) -> Tuple[Path, Path]:
    """Download YuNet and SFace ONNX models from OpenCV Zoo if missing."""
    ensure_dirs()
    targets = [
        (YUNET_MODEL_PATH, YUNET_URL, "YuNet Face Detector"),
        (SFACE_MODEL_PATH, SFACE_URL, "SFace Face Recognizer"),
    ]
    for path, url, label in targets:
        if path.exists() and path.stat().st_size > 10_000:
            continue
        if progress_cb:
            progress_cb(f"Đang tải model {label}...")
        tmp_path = path.with_suffix(".tmp")
        urllib.request.urlretrieve(url, tmp_path)
        tmp_path.replace(path)
    return YUNET_MODEL_PATH, SFACE_MODEL_PATH


class FaceEngine2D:
    def __init__(self, cosine_threshold: float = 0.45) -> None:
        self.cosine_threshold = float(cosine_threshold)
        yunet_path, sface_path = ensure_models()

        self.detector = cv2.FaceDetectorYN.create(
            model=str(yunet_path),
            config="",
            input_size=(320, 320),
            score_threshold=0.75,
            nms_threshold=0.3,
            top_k=5000,
        )
        self.recognizer = cv2.FaceRecognizerSF.create(
            model=str(sface_path),
            config="",
        )
        self.embeddings: np.ndarray = np.empty((0, 128), dtype=np.float32)
        self.reload_embeddings()

    def reload_embeddings(self) -> int:
        ensure_dirs()
        if EMBEDDINGS_FILE.exists():
            try:
                data = np.load(str(EMBEDDINGS_FILE))
                arr = data["embeddings"].astype(np.float32)
                if arr.ndim == 2 and arr.shape[1] == 128:
                    self.embeddings = arr
                    return len(self.embeddings)
            except Exception:
                pass
        self.embeddings = np.empty((0, 128), dtype=np.float32)
        return 0

    def save_embeddings(self) -> None:
        ensure_dirs()
        np.savez_compressed(str(EMBEDDINGS_FILE), embeddings=self.embeddings)

    def clear_embeddings(self) -> None:
        self.embeddings = np.empty((0, 128), dtype=np.float32)
        if EMBEDDINGS_FILE.exists():
            EMBEDDINGS_FILE.unlink()

    def enrolled_count(self) -> int:
        return int(self.embeddings.shape[0])

    def detect_largest_face(self, frame_bgr: np.ndarray) -> Optional[np.ndarray]:
        """Detect faces in a BGR frame and return the largest face row (15 floats)."""
        if frame_bgr is None or frame_bgr.size == 0:
            return None
        h, w = frame_bgr.shape[:2]
        self.detector.setInputSize((w, h))
        _, faces = self.detector.detect(frame_bgr)
        if faces is None or len(faces) == 0:
            return None
        areas = faces[:, 2] * faces[:, 3]
        idx = int(np.argmax(areas))
        return faces[idx]

    def extract_feature(self, frame_bgr: np.ndarray, face_row: np.ndarray) -> np.ndarray:
        """Align face and extract normalized 128-D SFace feature vector."""
        aligned = self.recognizer.alignCrop(frame_bgr, face_row)
        feature = self.recognizer.feature(aligned)
        return feature.reshape(1, 128).astype(np.float32)

    def enroll_from_frame(self, frame_bgr: np.ndarray) -> Tuple[bool, str]:
        """Extract face embedding from a single frame and add it to the database."""
        face = self.detect_largest_face(frame_bgr)
        if face is None:
            return False, "Không tìm thấy khuôn mặt trong khung hình."
        feat = self.extract_feature(frame_bgr, face)
        if self.embeddings.shape[0] == 0:
            self.embeddings = feat
        else:
            self.embeddings = np.vstack([self.embeddings, feat])
        self.save_embeddings()
        return True, f"Đã lưu mẫu khuôn mặt #{self.embeddings.shape[0]}."

    def score_face(self, frame_bgr: np.ndarray, face_row: np.ndarray) -> float:
        """Compute best cosine similarity against all enrolled embeddings."""
        if self.embeddings.shape[0] == 0:
            return 0.0
        feat = self.extract_feature(frame_bgr, face_row)
        best_score = -1.0
        for stored in self.embeddings:
            score = float(
                self.recognizer.match(
                    feat,
                    stored.reshape(1, 128),
                    cv2.FaceRecognizerSF_FR_COSINE,
                )
            )
            if score > best_score:
                best_score = score
        return best_score

    def match_frame(self, frame_bgr: np.ndarray) -> FaceMatchResult:
        """Detect largest face and match against enrolled embeddings."""
        face = self.detect_largest_face(frame_bgr)
        if face is None:
            return FaceMatchResult(False, 0.0, None, "Không phát hiện khuôn mặt")

        bbox = (int(face[0]), int(face[1]), int(face[2]), int(face[3]))
        if self.embeddings.shape[0] == 0:
            return FaceMatchResult(False, 0.0, bbox, "Chưa đăng ký khuôn mặt nào")

        best_score = self.score_face(frame_bgr, face)
        matched = best_score >= self.cosine_threshold
        msg = (
            f"Khớp khuôn mặt ({best_score:.2f})"
            if matched
            else f"Không khớp ({best_score:.2f})"
        )
        return FaceMatchResult(matched, best_score, bbox, msg)

    def scan_webcam_for_match(
        self,
        camera_index: int = 0,
        timeout_sec: float = 12.0,
        required_consecutive: int = 2,
        security_level: str = "high",
        progress_cb: Optional[Callable[[str], None]] = None,
    ) -> FaceMatchResult:
        """
        Open the 2D webcam and run authentication according to `security_level`:
          - "basic"  : 2D face match only
          - "high"   : 2D face match + passive anti-spoof + random 3D head-turn liveness
          - "strict" : "high" with stricter thresholds and tighter 3D parallax check
        """
        self.reload_embeddings()
        if self.enrolled_count() == 0:
            return FaceMatchResult(False, 0.0, None, "Chưa có dữ liệu khuôn mặt đã đăng ký")

        cap = cv2.VideoCapture(int(camera_index), cv2.CAP_DSHOW)
        if not cap.isOpened():
            cap = cv2.VideoCapture(int(camera_index))
        if not cap.isOpened():
            return FaceMatchResult(False, 0.0, None, f"Không thể mở webcam (index {camera_index})")

        cap.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
        cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)

        use_liveness = security_level in ("high", "strict")
        strict_mode = security_level == "strict"
        effective_threshold = (
            max(self.cosine_threshold, 0.48) if strict_mode else self.cosine_threshold
        )
        relaxed_turn_threshold = max(0.30, effective_threshold - 0.12)

        liveness = ActiveLivenessSession(strict=strict_mode) if use_liveness else None
        last_sent_prompt = ""

        def emit(msg: str) -> None:
            nonlocal last_sent_prompt
            if progress_cb and msg and msg != last_sent_prompt:
                last_sent_prompt = msg
                progress_cb(msg)

        start = time.monotonic()
        consecutive = 0
        best_score = 0.0
        last_msg = "Không phát hiện khuôn mặt"
        prev_gray_roi = None
        last_face_frame = None
        spoof_hits = 0

        try:
            for _ in range(3):
                cap.read()

            if liveness is not None:
                emit(liveness.prompt_text)
            else:
                emit("Đang quét khuôn mặt 2D qua webcam...")

            while (time.monotonic() - start) < timeout_sec:
                ok, raw_frame = cap.read()
                if not ok or raw_frame is None:
                    time.sleep(0.04)
                    continue

                # Mirror consistently so LEFT/RIGHT matches user's natural mirror view
                frame = cv2.flip(raw_frame, 1)
                face = self.detect_largest_face(frame)
                if face is None:
                    consecutive = 0
                    time.sleep(0.03)
                    continue

                last_face_frame = frame.copy()
                bbox = (int(face[0]), int(face[1]), int(face[2]), int(face[3]))
                score = self.score_face(frame, face)
                if score > best_score:
                    best_score = score
                matched = score >= effective_threshold

                if not use_liveness:
                    last_msg = f"Khớp ({score:.2f})" if matched else f"Không khớp ({score:.2f})"
                    if matched:
                        consecutive += 1
                        if consecutive >= max(1, int(required_consecutive)):
                            return FaceMatchResult(
                                True,
                                score,
                                bbox,
                                f"Xác thực khuôn mặt thành công ({score:.2f})",
                            )
                    else:
                        consecutive = 0
                    time.sleep(0.03)
                    continue

                # High / Strict mode: Passive Anti-Spoofing + Active 3D Head-Turn Liveness
                passive_ok, passive_msg, prev_gray_roi = check_passive_spoof(
                    frame, face, prev_gray_roi
                )
                if not passive_ok:
                    spoof_hits += 1
                    last_msg = passive_msg
                    time.sleep(0.04)
                    continue

                pose = compute_pose_metrics(frame, face)
                if pose is None:
                    time.sleep(0.03)
                    continue

                assert liveness is not None
                prompt, passed = liveness.update(
                    pose=pose,
                    face_matched=matched,
                    face_score=score,
                    relaxed_turn_threshold=relaxed_turn_threshold,
                )
                emit(prompt)
                last_msg = (
                    "Chưa hoàn thành bước quay đầu xác thực người thật"
                    if liveness.stage == "TURN"
                    else f"Không khớp khuôn mặt ({score:.2f})"
                )

                if passed:
                    return FaceMatchResult(
                        True,
                        best_score,
                        bbox,
                        f"Xác thực người thật thành công ({best_score:.2f})",
                    )
                time.sleep(0.03)

            spoof_flag = spoof_hits >= 5 or (liveness is not None and liveness.stage == "TURN")
            return FaceMatchResult(
                False,
                best_score,
                None,
                f"Thất bại ({timeout_sec:.0f}s): {last_msg}",
                spoof_suspected=spoof_flag,
                snapshot_bgr=last_face_frame,
            )
        finally:
            cap.release()
