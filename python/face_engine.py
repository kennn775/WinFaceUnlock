"""
2D Face Recognition Engine using OpenCV YuNet (detector) + SFace (recognizer),
hardened with Silent-Face-Anti-Spoofing AI (MiniFASNetV2 + MiniFASNetV1SE),
Eye-Blink Non-Rigid Liveness, and Randomized 3D Head-Turn Parallax.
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
from cred_store import sign_embeddings_file, verify_embeddings_integrity
from liveness import (
    ActiveLivenessSession,
    MiniFASNetEnsemble,
    OpticalFlowAntiSpoof,
    check_passive_spoof,
    compute_eye_openness,
    compute_pose_metrics,
)


@dataclass
class FaceMatchResult:
    matched: bool
    score: float
    bbox: Optional[Tuple[int, int, int, int]] = None
    message: str = ""
    spoof_suspected: bool = False
    snapshot_bgr: Optional[np.ndarray] = None
    fas_real_prob: float = 1.0
    fas_is_real: bool = True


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
    def __init__(
        self,
        cosine_threshold: float = 0.45,
        fas_threshold: float = 0.65,
    ) -> None:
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
        self.fas = MiniFASNetEnsemble(real_threshold=float(fas_threshold))
        self.embeddings: np.ndarray = np.empty((0, 128), dtype=np.float32)
        self.integrity_ok: bool = True
        self.integrity_message: str = ""
        self.reload_embeddings(auto_sign_if_missing=True)

    def reload_embeddings(self, auto_sign_if_missing: bool = False) -> int:
        ensure_dirs()
        self.integrity_ok, self.integrity_message = verify_embeddings_integrity(
            auto_sign_if_missing=auto_sign_if_missing
        )
        if not self.integrity_ok:
            self.embeddings = np.empty((0, 128), dtype=np.float32)
            return 0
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
        sign_embeddings_file()
        self.integrity_ok = True
        self.integrity_message = "Toàn vẹn dữ liệu khuôn mặt hợp lệ (HMAC-SHA256)."

    def clear_embeddings(self) -> None:
        self.embeddings = np.empty((0, 128), dtype=np.float32)
        if EMBEDDINGS_FILE.exists():
            EMBEDDINGS_FILE.unlink()
        sign_embeddings_file()
        self.integrity_ok = True

    def enrolled_count(self) -> int:
        return int(self.embeddings.shape[0])

    def detect_largest_face(self, frame_bgr: np.ndarray) -> Optional[np.ndarray]:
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
        aligned = self.recognizer.alignCrop(frame_bgr, face_row)
        feature = self.recognizer.feature(aligned)
        return feature.reshape(1, 128).astype(np.float32)

    def enroll_from_frame(self, frame_bgr: np.ndarray) -> Tuple[bool, str]:
        face = self.detect_largest_face(frame_bgr)
        if face is None:
            return False, "Không tìm thấy khuôn mặt trong khung hình."
        bbox = (int(face[0]), int(face[1]), int(face[2]), int(face[3]))
        fas_res = self.fas.predict(frame_bgr, bbox)
        if not fas_res.is_real:
            return (
                False,
                f"Từ chối đăng ký: AI nghi ngờ ảnh giả mạo (Real: {fas_res.real_prob*100:.0f}%).",
            )
        feat = self.extract_feature(frame_bgr, face)
        if self.embeddings.shape[0] == 0:
            self.embeddings = feat
        else:
            self.embeddings = np.vstack([self.embeddings, feat])
        self.save_embeddings()
        return True, f"Đã lưu mẫu khuôn mặt thật #{self.embeddings.shape[0]}."

    def score_face(self, frame_bgr: np.ndarray, face_row: np.ndarray) -> float:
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

    def match_frame(self, frame_bgr: np.ndarray, run_fas: bool = True) -> FaceMatchResult:
        """Detect largest face, run AI anti-spoofing, and match against enrolled embeddings."""
        face = self.detect_largest_face(frame_bgr)
        if face is None:
            return FaceMatchResult(False, 0.0, None, "Không phát hiện khuôn mặt")

        bbox = (int(face[0]), int(face[1]), int(face[2]), int(face[3]))
        fas_prob = 1.0
        fas_real = True
        if run_fas:
            fas_res = self.fas.predict(frame_bgr, bbox)
            fas_prob = fas_res.real_prob
            fas_real = fas_res.is_real

        if self.embeddings.shape[0] == 0:
            return FaceMatchResult(
                False,
                0.0,
                bbox,
                "Chưa đăng ký khuôn mặt nào",
                spoof_suspected=not fas_real,
                fas_real_prob=fas_prob,
                fas_is_real=fas_real,
            )

        best_score = self.score_face(frame_bgr, face)
        matched = (best_score >= self.cosine_threshold) and fas_real
        if not fas_real:
            msg = f"GIẢ MẠO (AI Real: {fas_prob*100:.0f}%)"
        elif matched:
            msg = f"Khớp ({best_score:.2f}) | Real {fas_prob*100:.0f}%"
        else:
            msg = f"Không khớp ({best_score:.2f})"
        return FaceMatchResult(
            matched=matched,
            score=best_score,
            bbox=bbox,
            message=msg,
            spoof_suspected=not fas_real,
            fas_real_prob=fas_prob,
            fas_is_real=fas_real,
        )

    def scan_webcam_for_match(
        self,
        camera_index: int = 0,
        timeout_sec: float = 12.0,
        required_consecutive: int = 2,
        security_level: str = "high",
        fas_threshold: float = 0.65,
        use_optical_flow: bool = True,
        progress_cb: Optional[Callable[[str], None]] = None,
    ) -> FaceMatchResult:
        """
        Open the 2D webcam and authenticate according to `security_level`:
          - "basic"  : 2D face match only
          - "high"   : AI MiniFASNet Anti-Spoof + Optical Flow Rigid-Plane Check + Eye Blink + 3D Head-Turn
          - "strict" : "high" with stricter AI/cosine thresholds and tighter liveness
        """
        self.reload_embeddings(auto_sign_if_missing=False)
        if not self.integrity_ok:
            return FaceMatchResult(
                matched=False,
                score=0.0,
                bbox=None,
                message=self.integrity_message,
                spoof_suspected=True,
            )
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
        self.fas.real_threshold = max(float(fas_threshold), 0.75) if strict_mode else float(fas_threshold)
        relaxed_turn_threshold = max(0.32, effective_threshold - 0.12)
        spoof_abort_frames = 3 if strict_mode else 4

        liveness = ActiveLivenessSession(strict=strict_mode) if use_liveness else None
        opt_flow = (
            OpticalFlowAntiSpoof(strict=strict_mode)
            if (use_liveness and use_optical_flow)
            else None
        )
        last_sent_prompt = ""

        def emit(msg: str) -> None:
            nonlocal last_sent_prompt
            if progress_cb and msg and msg != last_sent_prompt:
                last_sent_prompt = msg
                progress_cb(msg)

        start = time.monotonic()
        consecutive = 0
        consecutive_spoof = 0
        consecutive_passive_spoof = 0
        best_score = 0.0
        last_msg = "Không phát hiện khuôn mặt"
        last_face_frame = None

        try:
            for _ in range(4):
                cap.read()

            if liveness is not None:
                emit(liveness.prompt_text)
            else:
                emit("Đang quét khuôn mặt 2D qua webcam...")

            while (time.monotonic() - start) < timeout_sec:
                ok, raw_frame = cap.read()
                if not ok or raw_frame is None:
                    time.sleep(0.03)
                    continue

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

                # Layer 1: AI MiniFASNet Anti-Spoofing on EVERY frame (immediate abort on spoof)
                fas_res = self.fas.predict(frame, bbox)
                if not fas_res.is_real:
                    consecutive_spoof += 1
                    last_msg = f"Phát hiện giả mạo (AI Real: {fas_res.real_prob*100:.0f}%)"
                    if consecutive_spoof >= spoof_abort_frames:
                        abort_msg = (
                            f"Phát hiện giả mạo (ảnh/màn hình — AI: {fas_res.real_prob*100:.0f}%)! "
                            "Đã hủy quét ngay lập tức."
                        )
                        emit(abort_msg)
                        return FaceMatchResult(
                            matched=False,
                            score=score,
                            bbox=bbox,
                            message=abort_msg,
                            spoof_suspected=True,
                            snapshot_bgr=frame.copy(),
                            fas_real_prob=fas_res.real_prob,
                            fas_is_real=False,
                        )
                    time.sleep(0.03)
                    continue
                else:
                    consecutive_spoof = 0

                # Layer 2: Passive physical check + Optical Flow rigid-plane check
                passive_ok, passive_msg = check_passive_spoof(frame, face)
                if not passive_ok:
                    consecutive_passive_spoof += 1
                    last_msg = passive_msg
                    if consecutive_passive_spoof >= 6:
                        abort_msg = f"Phát hiện giả mạo ({passive_msg})! Đã hủy quét ngay lập tức."
                        emit(abort_msg)
                        return FaceMatchResult(
                            matched=False,
                            score=score,
                            bbox=bbox,
                            message=abort_msg,
                            spoof_suspected=True,
                            snapshot_bgr=frame.copy(),
                            fas_real_prob=fas_res.real_prob,
                            fas_is_real=False,
                        )
                    time.sleep(0.03)
                    continue
                else:
                    consecutive_passive_spoof = 0

                if opt_flow is not None:
                    flow_ok, flow_msg = opt_flow.update(frame, bbox)
                    if not flow_ok:
                        emit(flow_msg)
                        return FaceMatchResult(
                            matched=False,
                            score=score,
                            bbox=bbox,
                            message=flow_msg,
                            spoof_suspected=True,
                            snapshot_bgr=frame.copy(),
                            fas_real_prob=fas_res.real_prob,
                            fas_is_real=False,
                        )

                # Layer 3: Active Eye-Blink + Randomized 3D Head-Turn Liveness
                pose = compute_pose_metrics(frame, face)
                if pose is None:
                    time.sleep(0.03)
                    continue

                eye_openness = compute_eye_openness(frame, face)
                eye_center = (
                    0.5 * (float(face[4]) + float(face[6])),
                    0.5 * (float(face[5]) + float(face[7])),
                )

                assert liveness is not None
                prompt, passed = liveness.update(
                    pose=pose,
                    eye_openness=eye_openness,
                    eye_center=eye_center,
                    face_matched=matched,
                    face_score=score,
                    relaxed_turn_threshold=relaxed_turn_threshold,
                )
                emit(prompt)
                if liveness.stage == "BLINK":
                    last_msg = (
                        "Chưa phát hiện nháy mắt xác thực người thật"
                        if matched
                        else f"Không khớp khuôn mặt ({score:.2f})"
                    )
                else:
                    last_msg = "Chưa hoàn thành bước quay đầu xác thực 3D"

                if passed:
                    return FaceMatchResult(
                        matched=True,
                        score=best_score,
                        bbox=bbox,
                        message=f"Xác thực người thật thành công ({best_score:.2f} | AI: {fas_res.real_prob*100:.0f}%)",
                        fas_real_prob=fas_res.real_prob,
                        fas_is_real=True,
                    )
                time.sleep(0.03)

            spoof_flag = liveness is not None and (
                (liveness.stage == "BLINK" and best_score >= effective_threshold)
                or liveness.stage == "TURN"
            )
            return FaceMatchResult(
                matched=False,
                score=best_score,
                bbox=None,
                message=f"Thất bại ({timeout_sec:.0f}s): {last_msg}",
                spoof_suspected=spoof_flag,
                snapshot_bgr=last_face_frame,
            )
        finally:
            cap.release()
