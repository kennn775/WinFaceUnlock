"""
2D Face Recognition Engine using OpenCV YuNet (detector) + SFace (recognizer).
Works with any standard 2D RGB webcam on Windows.
"""

from __future__ import annotations

import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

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


@dataclass
class FaceMatchResult:
    matched: bool
    score: float
    bbox: Optional[Tuple[int, int, int, int]] = None
    message: str = ""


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
    def __init__(self, cosine_threshold: float = 0.40) -> None:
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
        # Pick the face with the largest bounding box area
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

    def match_frame(self, frame_bgr: np.ndarray) -> FaceMatchResult:
        """Detect largest face and match against enrolled embeddings."""
        face = self.detect_largest_face(frame_bgr)
        if face is None:
            return FaceMatchResult(False, 0.0, None, "Không phát hiện khuôn mặt")

        bbox = (int(face[0]), int(face[1]), int(face[2]), int(face[3]))
        if self.embeddings.shape[0] == 0:
            return FaceMatchResult(False, 0.0, bbox, "Chưa đăng ký khuôn mặt nào")

        feat = self.extract_feature(frame_bgr, face)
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
        timeout_sec: float = 8.0,
        required_consecutive: int = 2,
    ) -> FaceMatchResult:
        """
        Open the 2D webcam and scan until the face matches for `required_consecutive`
        frames or until `timeout_sec` expires.
        """
        self.reload_embeddings()
        if self.enrolled_count() == 0:
            return FaceMatchResult(False, 0.0, None, "Chưa có dữ liệu khuôn mặt đã đăng ký")

        # CAP_DSHOW is faster and more reliable on Windows webcams
        cap = cv2.VideoCapture(int(camera_index), cv2.CAP_DSHOW)
        if not cap.isOpened():
            cap = cv2.VideoCapture(int(camera_index))
        if not cap.isOpened():
            return FaceMatchResult(False, 0.0, None, f"Không thể mở webcam (index {camera_index})")

        cap.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
        cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)

        start = time.monotonic()
        consecutive = 0
        best_score = 0.0
        last_msg = "Không phát hiện khuôn mặt"

        try:
            # Warm-up a couple of frames for auto-exposure
            for _ in range(3):
                cap.read()

            while (time.monotonic() - start) < timeout_sec:
                ok, frame = cap.read()
                if not ok or frame is None:
                    time.sleep(0.05)
                    continue

                res = self.match_frame(frame)
                if res.score > best_score:
                    best_score = res.score
                last_msg = res.message

                if res.matched:
                    consecutive += 1
                    if consecutive >= max(1, int(required_consecutive)):
                        return FaceMatchResult(
                            True,
                            res.score,
                            res.bbox,
                            f"Xác thực khuôn mặt thành công ({res.score:.2f})",
                        )
                else:
                    consecutive = 0
                time.sleep(0.03)

            return FaceMatchResult(
                False,
                best_score,
                None,
                f"Hết thời gian quét ({timeout_sec:.0f}s). {last_msg}",
            )
        finally:
            cap.release()
