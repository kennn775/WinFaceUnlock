import os
from pathlib import Path

APP_NAME = "WinFaceUnlock"
PIPE_NAME = r"\\.\pipe\WinFaceUnlockPipe"

# Base project directory
PROJECT_DIR = Path(__file__).resolve().parent.parent
MODELS_DIR = PROJECT_DIR / "models"

# Shared data directory accessible by both user GUI and SYSTEM service
PROGRAM_DATA = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
DATA_DIR = PROGRAM_DATA / APP_NAME

CONFIG_FILE = DATA_DIR / "config.json"
EMBEDDINGS_FILE = DATA_DIR / "faces.npz"
EMBEDDINGS_SIG_FILE = DATA_DIR / "faces.npz.sig"
INTEGRITY_KEY_FILE = DATA_DIR / "integrity.key"
CRED_FILE = DATA_DIR / "credentials.dat"
EMAIL_CRED_FILE = DATA_DIR / "email_secret.dat"
LOG_FILE = DATA_DIR / "service.log"
AUDIT_LOG_FILE = DATA_DIR / "security_audit.log"
INTRUDER_DIR = DATA_DIR / "intruder_logs"

YUNET_MODEL_NAME = "face_detection_yunet_2023mar.onnx"
SFACE_MODEL_NAME = "face_recognition_sface_2021dec.onnx"
FAS_V2_MODEL_NAME = "MiniFASNetV2.onnx"
FAS_V1SE_MODEL_NAME = "MiniFASNetV1SE.onnx"

YUNET_MODEL_PATH = MODELS_DIR / YUNET_MODEL_NAME
SFACE_MODEL_PATH = MODELS_DIR / SFACE_MODEL_NAME
FAS_V2_MODEL_PATH = MODELS_DIR / FAS_V2_MODEL_NAME
FAS_V1SE_MODEL_PATH = MODELS_DIR / FAS_V1SE_MODEL_NAME

YUNET_URL = (
    "https://github.com/opencv/opencv_zoo/raw/main/models/"
    "face_detection_yunet/face_detection_yunet_2023mar.onnx"
)
SFACE_URL = (
    "https://github.com/opencv/opencv_zoo/raw/main/models/"
    "face_recognition_sface/face_recognition_sface_2021dec.onnx"
)
FAS_V2_URL = (
    "https://github.com/yakhyo/face-anti-spoofing/releases/download/weights/MiniFASNetV2.onnx"
)
FAS_V1SE_URL = (
    "https://github.com/yakhyo/face-anti-spoofing/releases/download/weights/MiniFASNetV1SE.onnx"
)

# Security levels:
#   "basic"  : 2D face match only
#   "high"   : AI MiniFASNet Anti-Spoof + Eye Blink + random 3D head-turn liveness
#   "strict" : "high" with stricter AI & cosine thresholds + tighter blink/3D check
DEFAULT_CONFIG = {
    "camera_index": 0,
    "cosine_threshold": 0.45,
    "fas_threshold": 0.65,
    "scan_timeout_sec": 12.0,
    "required_consecutive_matches": 2,
    "enabled": True,
    "security_level": "high",
    "max_failed_attempts": 5,
    "lockout_seconds": 60,
    "save_intruder_photo": True,
    "verify_logonui_caller": True,
    "optical_flow_antispoof": True,
    # Auto-lock when user leaves the desk (runs in user session via presence_guard.py)
    "auto_lock_enabled": False,
    "auto_lock_absence_sec": 60,
    "auto_lock_check_interval_sec": 5,
    # Email alert settings (SMTP password stored encrypted in EMAIL_CRED_FILE via DPAPI)
    "email_alert_enabled": False,
    "smtp_host": "smtp.gmail.com",
    "smtp_port": 587,
    "sender_email": "",
    "recipient_email": "",
}


def ensure_dirs() -> None:
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    INTRUDER_DIR.mkdir(parents=True, exist_ok=True)
