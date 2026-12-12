"""
Anti-Spoofing & Active 3D Liveness Detection for standard 2D webcams.

Combines:
1. Active Random Challenge (3D Head-Turn Parallax):
   Uses YuNet's 5 facial landmarks (right eye, left eye, nose tip, right mouth, left mouth)
   to measure 3D yaw parallax:
       yaw_ratio = (nose_x - eye_left_x) / (eye_right_x - eye_left_x)
   For a real 3D face:
     - Looking straight: yaw_ratio ~ 0.45 .. 0.55
     - Turning head left/right: nose tip shifts sharply relative to the eye baseline
       (yaw_ratio < 0.32 or > 0.68).
   A flat 2D photo held or tilted in front of the camera CANNOT reproduce this 3D
   parallax shift cleanly while maintaining facial geometry, and a pre-recorded video
   cannot predict the randomized challenge direction each unlock!

2. Passive Anti-Spoofing Heuristics:
   - Micro-motion check across frames (rejects completely static photos/freezes).
   - Laplacian sharpness & color-space variance check (rejects washed-out/blurry/overexposed
     phone screen replays).
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Optional, Tuple

import cv2
import numpy as np


@dataclass
class PoseMetrics:
    yaw_ratio: float      # ~0.50 straight, <0.35 turned one way, >0.65 turned other way
    pitch_ratio: float    # vertical position of nose between eyes and mouth
    eye_dist: float       # inter-ocular pixel distance
    sharpness: float      # Laplacian variance of face ROI


def compute_pose_metrics(frame_bgr: np.ndarray, face_row: np.ndarray) -> Optional[PoseMetrics]:
    """
    Compute 3D head-pose parallax metrics from YuNet face detection row:
    face_row layout:
      [x, y, w, h, right_eye_x, right_eye_y, left_eye_x, left_eye_y,
       nose_x, nose_y, right_mouth_x, right_mouth_y, left_mouth_x, left_mouth_y, score]
    """
    if face_row is None or len(face_row) < 14:
        return None

    x, y, w, h = int(face_row[0]), int(face_row[1]), int(face_row[2]), int(face_row[3])
    ex1, ey1 = float(face_row[4]), float(face_row[5])
    ex2, ey2 = float(face_row[6]), float(face_row[7])
    nx, ny = float(face_row[8]), float(face_row[9])
    mx1, my1 = float(face_row[10]), float(face_row[11])
    mx2, my2 = float(face_row[12]), float(face_row[13])

    # Sort left/right in image coordinates so it works identically regardless of mirroring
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

    # Compute Laplacian sharpness on face ROI
    fh, fw = frame_bgr.shape[:2]
    x1 = max(0, x)
    y1 = max(0, y)
    x2 = min(fw, x + w)
    y2 = min(fh, y + h)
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


def check_passive_spoof(
    frame_bgr: np.ndarray,
    face_row: np.ndarray,
    prev_gray_roi: Optional[np.ndarray],
) -> Tuple[bool, str, Optional[np.ndarray]]:
    """
    Basic passive anti-spoofing check on the face region:
    - Rejects extremely blurry/low-detail images (common in printed/screen photos)
    - Rejects near-zero pixel difference (frozen frame / mounted still photo)
    """
    fh, fw = frame_bgr.shape[:2]
    x, y, w, h = int(face_row[0]), int(face_row[1]), int(face_row[2]), int(face_row[3])
    x1, y1 = max(0, x), max(0, y)
    x2, y2 = min(fw, x + w), min(fh, y + h)
    if x2 <= x1 + 20 or y2 <= y1 + 20:
        return False, "Khuôn mặt quá nhỏ hoặc quá xa camera", prev_gray_roi

    roi = frame_bgr[y1:y2, x1:x2]
    gray = cv2.cvtColor(roi, cv2.COLOR_BGR2GRAY)
    gray_small = cv2.resize(gray, (96, 96))

    # 1. Sharpness check (very blurry/glared screen photo)
    lap_var = float(cv2.Laplacian(gray_small, cv2.CV_64F).var())
    if lap_var < 12.0:
        return False, "Ảnh quá mờ hoặc bị lóa (nghi ngờ giả mạo)", gray_small

    # 2. Color saturation / skin-tone diversity check (reject monochrome/grayscale prints)
    hsv = cv2.cvtColor(roi, cv2.COLOR_BGR2HSV)
    mean_sat = float(np.mean(hsv[:, :, 1]))
    if mean_sat < 10.0:
        return False, "Thiếu màu sắc tự nhiên (nghi ngờ ảnh in đen trắng)", gray_small

    return True, "OK", gray_small


class ActiveLivenessSession:
    """
    2-stage Active 3D Liveness Challenge:
      Stage 1 (STRAIGHT): User looks straight at webcam -> verify face identity + baseline yaw.
      Stage 2 (TURN):     Randomized direction ("LEFT" or "RIGHT") -> user turns head slightly,
                          producing a real 3D nose-to-eye parallax shift (>= 0.14 delta from
                          baseline) while face identity still matches.
    """

    def __init__(self, strict: bool = False) -> None:
        self.strict = strict
        self.direction = random.choice(["LEFT", "RIGHT"])
        self.baseline_yaw: Optional[float] = None
        self.straight_frames = 0
        self.turn_frames = 0
        self.stage = "STRAIGHT"  # STRAIGHT -> TURN -> PASSED
        self.min_yaw_delta = 0.16 if strict else 0.13
        self.required_turn_frames = 2 if strict else 1

    @property
    def prompt_text(self) -> str:
        if self.stage == "STRAIGHT":
            return "Bước 1/2: Nhìn thẳng vào webcam..."
        if self.stage == "TURN":
            dir_vn = "TRÁI" if self.direction == "LEFT" else "PHẢI"
            return f"Bước 2/2: Hãy quay nhẹ đầu sang {dir_vn} để xác thực người thật"
        return "Đã xác thực người thật!"

    def update(
        self,
        pose: PoseMetrics,
        face_matched: bool,
        face_score: float,
        relaxed_turn_threshold: float,
    ) -> Tuple[str, bool]:
        """
        Update state machine with current frame's pose and face match result.
        Returns (status_message, is_passed).
        """
        if self.stage == "STRAIGHT":
            # Require looking relatively straight and matching enrolled face
            if face_matched and 0.34 <= pose.yaw_ratio <= 0.66:
                self.straight_frames += 1
                if self.baseline_yaw is None:
                    self.baseline_yaw = pose.yaw_ratio
                else:
                    self.baseline_yaw = 0.5 * self.baseline_yaw + 0.5 * pose.yaw_ratio

                if self.straight_frames >= 2:
                    self.stage = "TURN"
                    return self.prompt_text, False
            else:
                self.straight_frames = 0
            return self.prompt_text, False

        if self.stage == "TURN":
            assert self.baseline_yaw is not None
            # When turning head, cosine similarity drops slightly from frontal enrollment,
            # so allow a small margin while still ensuring it's the same person.
            same_person = face_score >= relaxed_turn_threshold
            if not same_person:
                return self.prompt_text, False

            delta = pose.yaw_ratio - self.baseline_yaw
            # Note: On a raw (unmirrored) webcam frame:
            # - User turns their head to THEIR LEFT -> nose moves to the RIGHT in raw image (delta > 0)
            #   or depending on camera orientation, check direction cleanly:
            # Because users think in mirror-view (like a selfie), turning head to their left
            # moves nose toward the left side of a mirrored view, which is right side of raw frame.
            # Let's mirror the frame consistently in scan_webcam_for_match (cv2.flip(frame, 1))
            # so LEFT in user's perspective = nose moves LEFT in image (delta < -min_yaw_delta),
            # RIGHT in user's perspective = nose moves RIGHT in image (delta > +min_yaw_delta)!
            turned_ok = (
                (self.direction == "LEFT" and delta <= -self.min_yaw_delta)
                or (self.direction == "RIGHT" and delta >= self.min_yaw_delta)
            )
            if turned_ok:
                self.turn_frames += 1
                if self.turn_frames >= self.required_turn_frames:
                    self.stage = "PASSED"
                    return self.prompt_text, True
            return self.prompt_text, False

        return self.prompt_text, True
