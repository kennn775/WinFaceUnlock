"""
Multi-Layer Face Anti-Spoofing & Active Liveness Detection for standard 2D webcams.

Layer 1 — AI Face Anti-Spoofing (Silent-Face-Anti-Spoofing MiniFASNetV2 + MiniFASNetV1SE):
  Runs an ensemble of two lightweight ONNX CNNs via OpenCV DNN on every face frame:
    - MiniFASNetV2   (crop scale 2.7, 80x80 BGR)
    - MiniFASNetV1SE (crop scale 4.0, 80x80 BGR)
  Detects printed photos, smartphone/tablet screens, moire patterns, and specular screen glare.
  Triggers immediate abort when spoof is detected consecutively.

Layer 2 — Passive Physical Checks:
  Rejects overly blurry/glared images and grayscale/monochrome printouts.

Layer 3 — Active Non-Rigid + 3D Liveness (NO mouth-open challenge):
  - Eye Blink Detection (non-rigid facial deformation around both eyes using YuNet eye
    landmarks; impossible for any static 2D photo to perform).
  - Randomized 3D Head-Turn Parallax (LEFT or RIGHT chosen randomly each unlock;
    impossible for a pre-recorded replay video to predict).
"""

from __future__ import annotations

import random
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple

import cv2
import numpy as np

from config import (
    FAS_V1SE_MODEL_PATH,
    FAS_V1SE_URL,
    FAS_V2_MODEL_PATH,
    FAS_V2_URL,
    ensure_dirs,
)


@dataclass
class PoseMetrics:
    yaw_ratio: float      # ~0.50 straight, <0.35 turned left, >0.65 turned right
    pitch_ratio: float    # vertical position of nose between eyes and mouth
    eye_dist: float       # inter-ocular pixel distance
    sharpness: float      # Laplacian variance of face ROI


@dataclass
class FasResult:
    is_real: bool
    real_prob: float
    predicted_class: int  # 1 = Real, 0 or 2 = Spoof


def ensure_fas_models(progress_cb=None) -> Tuple[Path, Path]:
    """Download MiniFASNetV2 and MiniFASNetV1SE ONNX models if missing."""
    ensure_dirs()
    targets = [
        (FAS_V2_MODEL_PATH, FAS_V2_URL, "MiniFASNetV2 Anti-Spoof"),
        (FAS_V1SE_MODEL_PATH, FAS_V1SE_URL, "MiniFASNetV1SE Anti-Spoof"),
    ]
    for path, url, label in targets:
        if path.exists() and path.stat().st_size > 100_000:
            continue
        if progress_cb:
            progress_cb(f"Đang tải model AI {label}...")
        tmp_path = path.with_suffix(".tmp")
        urllib.request.urlretrieve(url, tmp_path)
        tmp_path.replace(path)
    return FAS_V2_MODEL_PATH, FAS_V1SE_MODEL_PATH


class MiniFASNetEnsemble:
    """Ensemble of MiniFASNetV2 (scale 2.7) and MiniFASNetV1SE (scale 4.0) via cv2.dnn."""

    def __init__(self, real_threshold: float = 0.65) -> None:
        self.real_threshold = float(real_threshold)
        v2_path, v1se_path = ensure_fas_models()
        self.net_v2 = cv2.dnn.readNetFromONNX(str(v2_path))
        self.net_v1se = cv2.dnn.readNetFromONNX(str(v1se_path))

    @staticmethod
    def _crop_scaled(image: np.ndarray, bbox_xywh: Tuple[int, int, int, int], scale: float) -> np.ndarray:
        src_h, src_w = image.shape[:2]
        x, y, box_w, box_h = bbox_xywh
        box_w = max(1, box_w)
        box_h = max(1, box_h)

        eff_scale = min((src_h - 1) / box_h, (src_w - 1) / box_w, scale)
        new_w = box_w * eff_scale
        new_h = box_h * eff_scale

        cx = x + box_w / 2.0
        cy = y + box_h / 2.0

        x1 = max(0, int(cx - new_w / 2.0))
        y1 = max(0, int(cy - new_h / 2.0))
        x2 = min(src_w - 1, int(cx + new_w / 2.0))
        y2 = min(src_h - 1, int(cy + new_h / 2.0))

        cropped = image[y1 : y2 + 1, x1 : x2 + 1]
        return cv2.resize(cropped, (80, 80), interpolation=cv2.INTER_LINEAR)

    @staticmethod
    def _infer_probs(net: cv2.dnn.Net, crop_bgr: np.ndarray) -> np.ndarray:
        # Silent-Face-Anti-Spoofing expects float32 BGR in [0, 255], NCHW (1, 3, 80, 80)
        blob = np.transpose(crop_bgr.astype(np.float32), (2, 0, 1))[np.newaxis, ...]
        net.setInput(blob)
        logits = net.forward()[0]
        e_x = np.exp(logits - np.max(logits))
        return e_x / np.sum(e_x)

    def predict(self, frame_bgr: np.ndarray, bbox_xywh: Tuple[int, int, int, int]) -> FasResult:
        crop_27 = self._crop_scaled(frame_bgr, bbox_xywh, 2.7)
        crop_40 = self._crop_scaled(frame_bgr, bbox_xywh, 4.0)

        p_v2 = self._infer_probs(self.net_v2, crop_27)
        p_v1 = self._infer_probs(self.net_v1se, crop_40)
        probs = 0.5 * (p_v2 + p_v1)

        pred_cls = int(np.argmax(probs))
        real_prob = float(probs[1])
        is_real = (pred_cls == 1) and (real_prob >= self.real_threshold)
        return FasResult(is_real=is_real, real_prob=real_prob, predicted_class=pred_cls)


def compute_pose_metrics(frame_bgr: np.ndarray, face_row: np.ndarray) -> Optional[PoseMetrics]:
    """Compute 3D head-pose parallax metrics from YuNet's 5 landmarks."""
    if face_row is None or len(face_row) < 14:
        return None

    x, y, w, h = int(face_row[0]), int(face_row[1]), int(face_row[2]), int(face_row[3])
    ex1, ey1 = float(face_row[4]), float(face_row[5])
    ex2, ey2 = float(face_row[6]), float(face_row[7])
    nx, ny = float(face_row[8]), float(face_row[9])
    mx1, my1 = float(face_row[10]), float(face_row[11])
    mx2, my2 = float(face_row[12]), float(face_row[13])

    left_ex = min(ex1, ex2)
    right_ex = max(ex1, ex2)
    eye_dx = right_ex - left_ex
    if eye_dx < 18.0:
        return None

    yaw_ratio = (nx - left_ex) / eye_dx

    eye_mid_y = 0.5 * (ey1 + ey2)
    mouth_mid_y = 0.5 * (my1 + my2)
    em_dy = mouth_mid_y - eye_mid_y
    pitch_ratio = (ny - eye_mid_y) / em_dy if em_dy > 10.0 else 0.5

    fh, fw = frame_bgr.shape[:2]
    x1, y1 = max(0, x), max(0, y)
    x2, y2 = min(fw, x + w), min(fh, y + h)
    sharpness = 0.0
    if x2 > x1 + 10 and y2 > y1 + 10:
        roi_gray = cv2.cvtColor(frame_bgr[y1:y2, x1:x2], cv2.COLOR_BGR2GRAY)
        sharpness = float(cv2.Laplacian(roi_gray, cv2.CV_64F).var())

    return PoseMetrics(
        yaw_ratio=yaw_ratio,
        pitch_ratio=pitch_ratio,
        eye_dist=eye_dx,
        sharpness=sharpness,
    )


def compute_eye_openness(frame_bgr: np.ndarray, face_row: np.ndarray) -> Optional[float]:
    """
    Estimate eye openness score from the two eye patches centered on YuNet's eye landmarks.
    When eyes are open, the dark iris/pupil contrasts strongly against sclera/skin, creating
    higher vertical gradient energy and darker center ratio; during a blink (eyelids closed),
    this openness signal dips cleanly and then rebounds.
    """
    if face_row is None or len(face_row) < 10:
        return None
    fh, fw = frame_bgr.shape[:2]
    ex1, ey1 = float(face_row[4]), float(face_row[5])
    ex2, ey2 = float(face_row[6]), float(face_row[7])
    eye_dist = float(np.hypot(ex2 - ex1, ey2 - ey1))
    if eye_dist < 22.0:
        return None

    half_w = int(max(10, eye_dist * 0.24))
    half_h = int(max(7, eye_dist * 0.16))

    scores = []
    for cx, cy in ((ex1, ey1), (ex2, ey2)):
        x1, y1 = max(0, int(cx) - half_w), max(0, int(cy) - half_h)
        x2, y2 = min(fw, int(cx) + half_w), min(fh, int(cy) + half_h)
        if x2 - x1 < 12 or y2 - y1 < 8:
            return None
        patch = cv2.cvtColor(frame_bgr[y1:y2, x1:x2], cv2.COLOR_BGR2GRAY)
        patch = cv2.resize(patch, (32, 20), interpolation=cv2.INTER_AREA)
        # Normalize illumination per patch so ambient light flicker doesn't look like a blink
        mean_val = float(np.mean(patch))
        if mean_val < 15.0:
            return None
        norm = patch.astype(np.float32) / (mean_val + 1e-5)

        # Center band (iris/pupil region) contrast & dark ratio
        center = norm[4:16, 8:24]
        std_val = float(np.std(center))
        dark_ratio = float(np.mean(center < 0.72))
        scores.append(std_val * 0.65 + dark_ratio * 0.35)

    return 0.5 * (scores[0] + scores[1])


class EyeBlinkTracker:
    """
    Detects a genuine blink (OPEN -> CLOSED dip -> OPEN rebound) while the face remains
    steady, rejecting static photos (zero dip) and abrupt camera shakes.
    """

    def __init__(self, strict: bool = False) -> None:
        self.strict = strict
        self.baseline: Optional[float] = None
        self.baseline_samples: list[float] = []
        self.prev_eye_center: Optional[Tuple[float, float]] = None
        self.state = "OPEN"  # OPEN -> CLOSED -> BLINKED
        self.closed_frames = 0
        self.dip_ratio = 0.78 if strict else 0.82
        self.rebound_ratio = 0.90 if strict else 0.88

    def update(self, openness: Optional[float], eye_center: Tuple[float, float], eye_dist: float) -> bool:
        if openness is None:
            return False

        # Reject sudden large face jumps (e.g., someone waving a photo to fake a dip)
        if self.prev_eye_center is not None:
            shift = float(np.hypot(
                eye_center[0] - self.prev_eye_center[0],
                eye_center[1] - self.prev_eye_center[1],
            ))
            if shift > eye_dist * 0.22:
                self.prev_eye_center = eye_center
                self.state = "OPEN"
                self.closed_frames = 0
                return False
        self.prev_eye_center = eye_center

        # Warm up baseline openness over the first 4 stable frames
        if self.baseline is None:
            self.baseline_samples.append(openness)
            if len(self.baseline_samples) >= 4:
                self.baseline = float(np.median(self.baseline_samples))
            return False

        ratio = openness / (self.baseline + 1e-5)

        if self.state == "OPEN":
            if ratio <= self.dip_ratio:
                self.state = "CLOSED"
                self.closed_frames = 1
            else:
                # Slowly adapt baseline while eyes are open
                self.baseline = 0.88 * self.baseline + 0.12 * openness
            return False

        if self.state == "CLOSED":
            if ratio >= self.rebound_ratio:
                if 1 <= self.closed_frames <= 12:
                    self.state = "BLINKED"
                    return True
                self.state = "OPEN"
                self.closed_frames = 0
            else:
                self.closed_frames += 1
                if self.closed_frames > 14:
                    # Stayed closed too long or lighting shifted -> reset
                    self.state = "OPEN"
                    self.closed_frames = 0
            return False

        return True


def check_passive_spoof(
    frame_bgr: np.ndarray,
    face_row: np.ndarray,
) -> Tuple[bool, str]:
    """Quick physical checks rejecting extreme blur/glare and monochrome printouts."""
    fh, fw = frame_bgr.shape[:2]
    x, y, w, h = int(face_row[0]), int(face_row[1]), int(face_row[2]), int(face_row[3])
    x1, y1 = max(0, x), max(0, y)
    x2, y2 = min(fw, x + w), min(fh, y + h)
    if x2 <= x1 + 20 or y2 <= y1 + 20:
        return False, "Khuôn mặt quá nhỏ hoặc quá xa camera"

    roi = frame_bgr[y1:y2, x1:x2]
    gray = cv2.cvtColor(roi, cv2.COLOR_BGR2GRAY)
    gray_small = cv2.resize(gray, (96, 96))

    lap_var = float(cv2.Laplacian(gray_small, cv2.CV_64F).var())
    if lap_var < 12.0:
        return False, "Ảnh quá mờ hoặc bị lóa màn hình"

    hsv = cv2.cvtColor(roi, cv2.COLOR_BGR2HSV)
    mean_sat = float(np.mean(hsv[:, :, 1]))
    if mean_sat < 10.0:
        return False, "Thiếu màu sắc da tự nhiên (ảnh đen trắng)"

    return True, "OK"


class OpticalFlowAntiSpoof:
    """
    Separates foreground face motion from surrounding border/background motion
    using Farneback Optical Flow on downscaled 160x120 frames (~1.5 ms on CPU).

    - Real 3D human turning head: face moves while background stays stationary.
    - Attacker holding/moving a phone or printed photo: face AND surrounding
      bezel/frame region move together in the same direction and speed (rigid plane).
    """

    def __init__(self, strict: bool = False) -> None:
        self.prev_gray: Optional[np.ndarray] = None
        self.rigid_hits = 0
        self.abort_hits = 4 if strict else 5

    def update(
        self,
        frame_bgr: np.ndarray,
        bbox_xywh: Tuple[int, int, int, int],
    ) -> Tuple[bool, str]:
        """
        Analyze current frame against previous frame.
        Returns (is_ok, message). is_ok=False means rigid-plane spoof confirmed.
        """
        fh, fw = frame_bgr.shape[:2]
        tw, th = 160, 120
        gray = cv2.cvtColor(
            cv2.resize(frame_bgr, (tw, th), interpolation=cv2.INTER_AREA),
            cv2.COLOR_BGR2GRAY,
        )

        if self.prev_gray is None:
            self.prev_gray = gray
            return True, "OK"

        flow = cv2.calcOpticalFlowFarneback(
            self.prev_gray, gray, None, 0.5, 2, 11, 2, 5, 1.1, 0
        )
        self.prev_gray = gray

        sx = tw / float(max(1, fw))
        sy = th / float(max(1, fh))
        x, y, w, h = bbox_xywh
        fx1 = max(0, int(x * sx))
        fy1 = max(0, int(y * sy))
        fx2 = min(tw, int((x + w) * sx))
        fy2 = min(th, int((y + h) * sy))

        if fx2 - fx1 < 10 or fy2 - fy1 < 10:
            return True, "OK"

        # Surrounding ring region (expanded 0.5x around face, excluding face itself)
        ox1 = max(0, int((x - 0.5 * w) * sx))
        oy1 = max(0, int((y - 0.4 * h) * sy))
        ox2 = min(tw, int((x + 1.5 * w) * sx))
        oy2 = min(th, int((y + 1.4 * h) * sy))

        face_flow = flow[fy1:fy2, fx1:fx2]
        f_vec = np.mean(face_flow.reshape(-1, 2), axis=0)
        f_mag = float(np.hypot(f_vec[0], f_vec[1]))

        # Only check rigid-plane coupling when there is noticeable motion
        if f_mag < 1.2:
            self.rigid_hits = max(0, self.rigid_hits - 1)
            return True, "OK"

        ring_mask = np.zeros((th, tw), dtype=bool)
        ring_mask[oy1:oy2, ox1:ox2] = True
        ring_mask[fy1:fy2, fx1:fx2] = False
        if not np.any(ring_mask):
            return True, "OK"

        b_vec = np.mean(flow[ring_mask], axis=0)
        b_mag = float(np.hypot(b_vec[0], b_vec[1]))

        cos_dir = float(np.dot(f_vec, b_vec) / (f_mag * b_mag + 1e-5))
        speed_ratio = b_mag / (f_mag + 1e-5)

        if cos_dir >= 0.82 and speed_ratio >= 0.58:
            self.rigid_hits += 1
            if self.rigid_hits >= self.abort_hits:
                return (
                    False,
                    "Phát hiện chuyển động mặt phẳng cứng (điện thoại/ảnh di chuyển)! Đã hủy quét.",
                )
        else:
            self.rigid_hits = max(0, self.rigid_hits - 1)

        return True, "OK"


class ActiveLivenessSession:
    """
    2-stage Active Liveness Challenge (NO mouth-open challenge):
      Stage 1 (BLINK): Look straight, match enrolled face, and blink once naturally.
      Stage 2 (TURN):  Turn head slightly LEFT or RIGHT (randomized each unlock) to
                       verify 3D nose-to-eye parallax while face identity still matches.
    """

    def __init__(self, strict: bool = False) -> None:
        self.strict = strict
        self.direction = random.choice(["LEFT", "RIGHT"])
        self.blink_tracker = EyeBlinkTracker(strict=strict)
        self.baseline_yaw: Optional[float] = None
        self.straight_match_frames = 0
        self.blinked = False
        self.turn_frames = 0
        self.stage = "BLINK"  # BLINK -> TURN -> PASSED
        self.min_yaw_delta = 0.16 if strict else 0.13
        self.required_turn_frames = 3 if strict else 2

    @property
    def prompt_text(self) -> str:
        if self.stage == "BLINK":
            return "Bước 1/2: Nhìn thẳng vào webcam và nháy mắt 1 lần..."
        if self.stage == "TURN":
            dir_vn = "TRÁI" if self.direction == "LEFT" else "PHẢI"
            return f"Bước 2/2: Quay nhẹ đầu sang {dir_vn} để hoàn tất"
        return "Đã xác thực người thật!"

    def update(
        self,
        pose: PoseMetrics,
        eye_openness: Optional[float],
        eye_center: Tuple[float, float],
        face_matched: bool,
        face_score: float,
        relaxed_turn_threshold: float,
    ) -> Tuple[str, bool]:
        if self.stage == "BLINK":
            if face_matched and 0.34 <= pose.yaw_ratio <= 0.66:
                self.straight_match_frames += 1
                if self.baseline_yaw is None:
                    self.baseline_yaw = pose.yaw_ratio
                else:
                    self.baseline_yaw = 0.7 * self.baseline_yaw + 0.3 * pose.yaw_ratio

                if self.blink_tracker.update(eye_openness, eye_center, pose.eye_dist):
                    self.blinked = True

                if self.blinked and self.straight_match_frames >= 3:
                    self.stage = "TURN"
                    return self.prompt_text, False
            return self.prompt_text, False

        if self.stage == "TURN":
            assert self.baseline_yaw is not None
            same_person = face_score >= relaxed_turn_threshold
            if not same_person:
                return self.prompt_text, False

            delta = pose.yaw_ratio - self.baseline_yaw
            turned_ok = (
                (self.direction == "LEFT" and delta <= -self.min_yaw_delta)
                or (self.direction == "RIGHT" and delta >= self.min_yaw_delta)
            )
            if turned_ok:
                self.turn_frames += 1
                if self.turn_frames >= self.required_turn_frames:
                    self.stage = "PASSED"
                    return self.prompt_text, True
            else:
                self.turn_frames = max(0, self.turn_frames - 1)
            return self.prompt_text, False

        return self.prompt_text, True
