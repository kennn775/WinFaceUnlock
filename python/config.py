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
CRED_FILE = DATA_DIR / "credentials.dat"
LOG_FILE = DATA_DIR / "service.log"

YUNET_MODEL_NAME = "face_detection_yunet_2023mar.onnx"
SFACE_MODEL_NAME = "face_recognition_sface_2021dec.onnx"

YUNET_MODEL_PATH = MODELS_DIR / YUNET_MODEL_NAME
SFACE_MODEL_PATH = MODELS_DIR / SFACE_MODEL_NAME

YUNET_URL = (
    "https://github.com/opencv/opencv_zoo/raw/main/models/"
    "face_detection_yunet/face_detection_yunet_2023mar.onnx"
)
SFACE_URL = (
    "https://github.com/opencv/opencv_zoo/raw/main/models/"
    "face_recognition_sface/face_recognition_sface_2021dec.onnx"
)

DEFAULT_CONFIG = {
    "camera_index": 0,
    "cosine_threshold": 0.40,
    "scan_timeout_sec": 8.0,
    "required_consecutive_matches": 2,
    "enabled": True,
}


def ensure_dirs() -> None:
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
