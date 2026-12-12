"""
WinFaceUnlock - Hardened 2D Face Unlock Management GUI (Tkinter).
Features:
  - Live 2D webcam preview with real-time AI Anti-Spoofing (MiniFASNet) badge
  - Face enrollment (rejects spoofed photos during enrollment too)
  - DPAPI-encrypted Windows credentials & SMTP Email App Password
  - Anti-Spoofing security levels (AI MiniFASNet + Eye Blink + 3D Head-Turn)
  - Email security alert configuration & instant test email
  - 1-click Admin install/uninstall of the Windows Credential Provider
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk
from typing import Optional

import cv2
from PIL import Image, ImageTk

sys.path.insert(0, str(Path(__file__).resolve().parent))

from config import INTRUDER_DIR, PROJECT_DIR, ensure_dirs
from cred_store import (
    clear_credentials,
    clear_email_password,
    has_credentials,
    has_email_password,
    load_config,
    load_credentials,
    save_config,
    save_credentials,
    save_email_password,
)
from email_alert import send_security_alert_email
from face_engine import FaceEngine2D
from test_client import send_pipe_command

BG_DARK = "#12151c"
BG_CARD = "#1b202b"
BG_INPUT = "#252c3b"
FG_TEXT = "#eef2f8"
FG_MUTED = "#98a4b8"
ACCENT = "#3b82f6"
SUCCESS = "#22c55e"
DANGER = "#ef4444"
WARNING = "#f59e0b"


class WinFaceUnlockApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("WinFaceUnlock — Mở khóa khuôn mặt 2D (AI Anti-Spoofing)")
        self.geometry("1100x780")
        self.minsize(1020, 720)
        self.configure(bg=BG_DARK)

        self.cfg = load_config()
        self.engine: Optional[FaceEngine2D] = None
        self.cap: Optional[cv2.VideoCapture] = None
        self.camera_running = False
        self.last_frame = None
        self._photo_img = None
        self._burst_remaining = 0

        self._setup_styles()
        self._build_ui()

        self.status_var.set("Đang khởi tạo YuNet + SFace + AI Anti-Spoofing (MiniFASNet)...")
        threading.Thread(target=self._init_engine_bg, daemon=True).start()
        self.after(1000, self._refresh_service_status)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _setup_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background=BG_DARK)
        style.configure("Card.TFrame", background=BG_CARD)
        style.configure("TNotebook", background=BG_DARK, borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background=BG_INPUT,
            foreground=FG_MUTED,
            font=("Segoe UI", 9, "bold"),
            padding=(12, 6),
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", BG_CARD)],
            foreground=[("selected", FG_TEXT)],
        )
        style.configure(
            "TLabel", background=BG_DARK, foreground=FG_TEXT, font=("Segoe UI", 10)
        )
        style.configure(
            "Card.TLabel", background=BG_CARD, foreground=FG_TEXT, font=("Segoe UI", 10)
        )
        style.configure(
            "Muted.TLabel",
            background=BG_CARD,
            foreground=FG_MUTED,
            font=("Segoe UI", 9),
        )
        style.configure(
            "Header.TLabel",
            background=BG_DARK,
            foreground=FG_TEXT,
            font=("Segoe UI", 15, "bold"),
        )
        style.configure(
            "CardTitle.TLabel",
            background=BG_CARD,
            foreground=FG_TEXT,
            font=("Segoe UI", 11, "bold"),
        )
        style.configure(
            "Accent.TButton",
            background=ACCENT,
            foreground="#ffffff",
            font=("Segoe UI", 9, "bold"),
            padding=(10, 6),
            borderwidth=0,
        )
        style.map("Accent.TButton", background=[("active", "#2563eb")])
        style.configure(
            "Secondary.TButton",
            background=BG_INPUT,
            foreground=FG_TEXT,
            font=("Segoe UI", 9, "bold"),
            padding=(10, 6),
            borderwidth=0,
        )
        style.map("Secondary.TButton", background=[("active", "#333d52")])
        style.configure(
            "Danger.TButton",
            background=DANGER,
            foreground="#ffffff",
            font=("Segoe UI", 9, "bold"),
            padding=(10, 6),
            borderwidth=0,
        )
        style.map("Danger.TButton", background=[("active", "#dc2626")])

    def _build_ui(self) -> None:
        header = ttk.Frame(self, padding=(20, 12, 20, 6))
        header.pack(fill="x")
        ttk.Label(
            header, text="WinFaceUnlock (AI Anti-Spoofing 2D)", style="Header.TLabel"
        ).pack(side="left")
        self.service_badge = tk.Label(
            header,
            text="Service: Đang kiểm tra...",
            bg=BG_INPUT,
            fg=WARNING,
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=4,
        )
        self.service_badge.pack(side="right")

        body = ttk.Frame(self, padding=(20, 6, 20, 8))
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=3)
        body.columnconfigure(1, weight=2)
        body.rowconfigure(0, weight=1)

        # LEFT: Camera Preview & Enrollment
        left_card = ttk.Frame(body, style="Card.TFrame", padding=14)
        left_card.grid(row=0, column=0, sticky="nsew", padx=(0, 12))

        ttk.Label(
            left_card,
            text="Webcam 2D & Kiểm tra AI chống giả mạo",
            style="CardTitle.TLabel",
        ).pack(anchor="w")
        self.face_info_var = tk.StringVar(value="Số mẫu đã đăng ký: 0")
        ttk.Label(
            left_card, textvariable=self.face_info_var, style="Muted.TLabel"
        ).pack(anchor="w", pady=(2, 8))

        self.video_label = tk.Label(
            left_card,
            text="Webcam đang tắt\nBấm 'Bật Webcam' để xem trước, đăng ký mặt thật hoặc thử giơ ảnh điện thoại để kiểm tra AI chống giả mạo",
            bg="#0b0d12",
            fg=FG_MUTED,
            font=("Segoe UI", 10),
            wraplength=460,
            width=64,
            height=22,
        )
        self.video_label.pack(fill="both", expand=True, pady=(0, 10))

        cam_btns = ttk.Frame(left_card, style="Card.TFrame")
        cam_btns.pack(fill="x")
        self.btn_cam = ttk.Button(
            cam_btns,
            text="Bật Webcam",
            style="Accent.TButton",
            command=self._toggle_camera,
        )
        self.btn_cam.pack(side="left", padx=(0, 8))
        ttk.Button(
            cam_btns,
            text="Chụp 1 mẫu",
            style="Secondary.TButton",
            command=self._enroll_single,
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            cam_btns,
            text="Chụp nhanh 5 mẫu",
            style="Secondary.TButton",
            command=self._enroll_burst,
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            cam_btns,
            text="Xóa dữ liệu mặt",
            style="Danger.TButton",
            command=self._clear_faces,
        ).pack(side="right")

        # RIGHT: Tabbed Settings Panel
        notebook = ttk.Notebook(body)
        notebook.grid(row=0, column=1, sticky="nsew")

        tab_main = ttk.Frame(notebook)
        tab_adv = ttk.Frame(notebook)
        tab_email = ttk.Frame(notebook)
        notebook.add(tab_main, text="  Bảo mật & Lock Screen  ")
        notebook.add(tab_adv, text="  Nâng cao & Auto-Lock  ")
        notebook.add(tab_email, text="  Cảnh báo Email  ")

        self._build_main_tab(tab_main)
        self._build_advanced_tab(tab_adv)
        self._build_email_tab(tab_email)

        # Bottom Status Bar
        self.status_var = tk.StringVar(value="Sẵn sàng.")
        status_bar = tk.Label(
            self,
            textvariable=self.status_var,
            bg="#0d1016",
            fg=FG_MUTED,
            anchor="w",
            padx=20,
            pady=6,
            font=("Segoe UI", 9),
        )
        status_bar.pack(fill="x", side="bottom")

    def _build_main_tab(self, parent: ttk.Frame) -> None:
        # Card 1: Windows Credentials
        cred_card = ttk.Frame(parent, style="Card.TFrame", padding=12)
        cred_card.pack(fill="x", pady=(6, 10))
        ttk.Label(
            cred_card, text="1. Tài khoản Windows (Mã hóa DPAPI)", style="CardTitle.TLabel"
        ).pack(anchor="w")

        creds_existing = None
        try:
            creds_existing = load_credentials()
        except Exception:
            pass
        default_user = (
            creds_existing["username"]
            if creds_existing
            else os.environ.get("USERNAME", "")
        )
        default_domain = creds_existing["domain"] if creds_existing else "."

        form = ttk.Frame(cred_card, style="Card.TFrame")
        form.pack(fill="x", pady=(4, 0))
        form.columnconfigure(1, weight=1)

        ttk.Label(form, text="Domain:", style="Card.TLabel").grid(
            row=0, column=0, sticky="w", pady=2, padx=(0, 8)
        )
        self.domain_var = tk.StringVar(value=default_domain)
        tk.Entry(
            form,
            textvariable=self.domain_var,
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_TEXT,
            relief="flat",
            font=("Segoe UI", 9),
        ).grid(row=0, column=1, sticky="ew", pady=2, ipady=3)

        ttk.Label(form, text="Username:", style="Card.TLabel").grid(
            row=1, column=0, sticky="w", pady=2, padx=(0, 8)
        )
        self.user_var = tk.StringVar(value=default_user)
        tk.Entry(
            form,
            textvariable=self.user_var,
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_TEXT,
            relief="flat",
            font=("Segoe UI", 9),
        ).grid(row=1, column=1, sticky="ew", pady=2, ipady=3)

        ttk.Label(form, text="Mật khẩu:", style="Card.TLabel").grid(
            row=2, column=0, sticky="w", pady=2, padx=(0, 8)
        )
        self.pass_var = tk.StringVar(value="")
        tk.Entry(
            form,
            textvariable=self.pass_var,
            show="•",
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_TEXT,
            relief="flat",
            font=("Segoe UI", 9),
        ).grid(row=2, column=1, sticky="ew", pady=2, ipady=3)

        self.cred_status_var = tk.StringVar(
            value="Đã lưu mật khẩu mã hóa DPAPI."
            if has_credentials()
            else "Chưa lưu mật khẩu đăng nhập."
        )
        ttk.Label(
            cred_card, textvariable=self.cred_status_var, style="Muted.TLabel"
        ).pack(anchor="w", pady=(4, 4))

        cred_btns = ttk.Frame(cred_card, style="Card.TFrame")
        cred_btns.pack(fill="x")
        ttk.Button(
            cred_btns, text="Lưu tài khoản", style="Accent.TButton", command=self._save_creds
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            cred_btns, text="Xóa mật khẩu", style="Secondary.TButton", command=self._clear_creds
        ).pack(side="left")

        # Card 2: Anti-Spoofing & Liveness Settings
        cfg_card = ttk.Frame(parent, style="Card.TFrame", padding=12)
        cfg_card.pack(fill="x", pady=(0, 10))
        ttk.Label(
            cfg_card,
            text="2. Bảo mật AI chống giả mạo & Liveness",
            style="CardTitle.TLabel",
        ).pack(anchor="w", pady=(0, 6))

        sgrid = ttk.Frame(cfg_card, style="Card.TFrame")
        sgrid.pack(fill="x")
        sgrid.columnconfigure(1, weight=1)

        self._sec_map = {
            "Cao (Khuyên dùng) — AI + Nháy mắt + Quay đầu 3D": "high",
            "Rất cao — AI chặt + Nháy mắt + Quay đầu 3D": "strict",
            "Cơ bản — Chỉ so khớp 2D nhanh": "basic",
        }
        self._sec_rev = {v: k for k, v in self._sec_map.items()}
        cur_sec = str(self.cfg.get("security_level", "high"))

        ttk.Label(sgrid, text="Mức bảo mật:", style="Card.TLabel").grid(
            row=0, column=0, sticky="w", pady=2, padx=(0, 8)
        )
        self.sec_level_var = tk.StringVar(
            value=self._sec_rev.get(cur_sec, self._sec_rev["high"])
        )
        ttk.Combobox(
            sgrid,
            textvariable=self.sec_level_var,
            values=list(self._sec_map.keys()),
            state="readonly",
            font=("Segoe UI", 9),
        ).grid(row=0, column=1, sticky="ew", pady=2)

        ttk.Label(sgrid, text="Camera / Timeout:", style="Card.TLabel").grid(
            row=1, column=0, sticky="w", pady=2, padx=(0, 8)
        )
        row_ct = ttk.Frame(sgrid, style="Card.TFrame")
        row_ct.grid(row=1, column=1, sticky="w", pady=2)
        self.cam_idx_var = tk.IntVar(value=int(self.cfg.get("camera_index", 0)))
        tk.Spinbox(
            row_ct,
            from_=0,
            to=5,
            textvariable=self.cam_idx_var,
            width=4,
            bg=BG_INPUT,
            fg=FG_TEXT,
            buttonbackground=BG_INPUT,
            relief="flat",
        ).pack(side="left", padx=(0, 10))
        ttk.Label(row_ct, text="Timeout (s):", style="Muted.TLabel").pack(
            side="left", padx=(0, 4)
        )
        self.timeout_var = tk.DoubleVar(value=float(self.cfg.get("scan_timeout_sec", 12.0)))
        tk.Spinbox(
            row_ct,
            from_=5,
            to=25,
            increment=1,
            textvariable=self.timeout_var,
            width=4,
            bg=BG_INPUT,
            fg=FG_TEXT,
            buttonbackground=BG_INPUT,
            relief="flat",
        ).pack(side="left")

        ttk.Label(sgrid, text="Ngưỡng khớp mặt:", style="Card.TLabel").grid(
            row=2, column=0, sticky="w", pady=2, padx=(0, 8)
        )
        self.thresh_var = tk.DoubleVar(value=float(self.cfg.get("cosine_threshold", 0.45)))
        t_row = ttk.Frame(sgrid, style="Card.TFrame")
        t_row.grid(row=2, column=1, sticky="ew", pady=2)
        ttk.Scale(
            t_row,
            from_=0.32,
            to=0.65,
            variable=self.thresh_var,
            command=lambda _: self.thresh_lbl.config(text=f"{self.thresh_var.get():.2f}"),
        ).pack(side="left", fill="x", expand=True)
        self.thresh_lbl = ttk.Label(
            t_row, text=f"{self.thresh_var.get():.2f}", style="Card.TLabel", width=5
        )
        self.thresh_lbl.pack(side="right", padx=(6, 0))

        ttk.Label(sgrid, text="Ngưỡng AI thật:", style="Card.TLabel").grid(
            row=3, column=0, sticky="w", pady=2, padx=(0, 8)
        )
        self.fas_var = tk.DoubleVar(value=float(self.cfg.get("fas_threshold", 0.65)))
        f_row = ttk.Frame(sgrid, style="Card.TFrame")
        f_row.grid(row=3, column=1, sticky="ew", pady=2)
        ttk.Scale(
            f_row,
            from_=0.45,
            to=0.90,
            variable=self.fas_var,
            command=lambda _: self.fas_lbl.config(text=f"{self.fas_var.get():.2f}"),
        ).pack(side="left", fill="x", expand=True)
        self.fas_lbl = ttk.Label(
            f_row, text=f"{self.fas_var.get():.2f}", style="Card.TLabel", width=5
        )
        self.fas_lbl.pack(side="right", padx=(6, 0))

        self.enabled_var = tk.BooleanVar(value=bool(self.cfg.get("enabled", True)))
        tk.Checkbutton(
            cfg_card,
            text="Bật mở khóa khuôn mặt trên màn hình khóa",
            variable=self.enabled_var,
            bg=BG_CARD,
            fg=FG_TEXT,
            selectcolor=BG_INPUT,
            activebackground=BG_CARD,
            activeforeground=FG_TEXT,
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(4, 0))

        self.intruder_var = tk.BooleanVar(
            value=bool(self.cfg.get("save_intruder_photo", True))
        )
        tk.Checkbutton(
            cfg_card,
            text="Tự động lưu ảnh bằng chứng khi phát hiện giả mạo / sai mặt",
            variable=self.intruder_var,
            bg=BG_CARD,
            fg=FG_TEXT,
            selectcolor=BG_INPUT,
            activebackground=BG_CARD,
            activeforeground=FG_TEXT,
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(0, 6))

        cfg_btns = ttk.Frame(cfg_card, style="Card.TFrame")
        cfg_btns.pack(fill="x")
        ttk.Button(
            cfg_btns, text="Lưu cài đặt", style="Accent.TButton", command=self._save_settings
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            cfg_btns,
            text="Mở thư mục ảnh cảnh báo",
            style="Secondary.TButton",
            command=self._open_intruder_folder,
        ).pack(side="left")

        # Card 3: Lock Screen Provider Integration
        sys_card = ttk.Frame(parent, style="Card.TFrame", padding=12)
        sys_card.pack(fill="x")
        ttk.Label(
            sys_card, text="3. Tích hợp Windows Lock Screen", style="CardTitle.TLabel"
        ).pack(anchor="w", pady=(0, 6))

        sys_btns = ttk.Frame(sys_card, style="Card.TFrame")
        sys_btns.pack(fill="x", pady=(0, 6))
        ttk.Button(
            sys_btns,
            text="Cài Credential Provider (Admin)",
            style="Accent.TButton",
            command=lambda: self._run_admin_script("install_provider.ps1"),
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            sys_btns,
            text="Gỡ bỏ (Admin)",
            style="Danger.TButton",
            command=lambda: self._run_admin_script("uninstall_provider.ps1"),
        ).pack(side="left")

        ttk.Button(
            sys_card,
            text="Kiểm thử quét qua Background Service (TEST_SCAN)",
            style="Secondary.TButton",
            command=self._test_service_scan,
        ).pack(fill="x", pady=(2, 0))

    def _build_advanced_tab(self, parent: ttk.Frame) -> None:
        card1 = ttk.Frame(parent, style="Card.TFrame", padding=14)
        card1.pack(fill="x", pady=(6, 10))
        ttk.Label(
            card1,
            text="Bảo mật hệ thống & Chống giả mạo sâu",
            style="CardTitle.TLabel",
        ).pack(anchor="w", pady=(0, 6))

        self.integrity_var = tk.StringVar(value="Toàn vẹn dữ liệu khuôn mặt (HMAC-SHA256): Đang kiểm tra...")
        ttk.Label(
            card1, textvariable=self.integrity_var, style="Muted.TLabel", wraplength=360
        ).pack(anchor="w", pady=(0, 8))

        self.opt_flow_var = tk.BooleanVar(
            value=bool(self.cfg.get("optical_flow_antispoof", True))
        )
        tk.Checkbutton(
            card1,
            text="Optical Flow: Phân tách chuyển động mặt & hậu cảnh (chặn cầm điện thoại)",
            variable=self.opt_flow_var,
            bg=BG_CARD,
            fg=FG_TEXT,
            selectcolor=BG_INPUT,
            activebackground=BG_CARD,
            activeforeground=FG_TEXT,
            wraplength=340,
            justify="left",
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(0, 6))

        self.verify_logonui_var = tk.BooleanVar(
            value=bool(self.cfg.get("verify_logonui_caller", True))
        )
        tk.Checkbutton(
            card1,
            text="Chỉ chấp nhận tiến trình C:\\Windows\\System32\\LogonUI.exe gọi mở khóa",
            variable=self.verify_logonui_var,
            bg=BG_CARD,
            fg=FG_TEXT,
            selectcolor=BG_INPUT,
            activebackground=BG_CARD,
            activeforeground=FG_TEXT,
            wraplength=340,
            justify="left",
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(0, 8))

        row_lock = ttk.Frame(card1, style="Card.TFrame")
        row_lock.pack(fill="x", pady=(0, 4))
        ttk.Label(
            row_lock, text="Khóa tạm thời 60s sau số lần sai/giả mạo:", style="Card.TLabel"
        ).pack(side="left", padx=(0, 8))
        self.max_fail_var = tk.IntVar(value=int(self.cfg.get("max_failed_attempts", 5)))
        tk.Spinbox(
            row_lock,
            from_=2,
            to=15,
            textvariable=self.max_fail_var,
            width=4,
            bg=BG_INPUT,
            fg=FG_TEXT,
            buttonbackground=BG_INPUT,
            relief="flat",
        ).pack(side="left")

        card2 = ttk.Frame(parent, style="Card.TFrame", padding=14)
        card2.pack(fill="x", pady=(0, 10))
        ttk.Label(
            card2,
            text="Tự động khóa Windows khi rời khỏi bàn (Presence Guard)",
            style="CardTitle.TLabel",
        ).pack(anchor="w", pady=(0, 6))
        ttk.Label(
            card2,
            text="Kiểm tra nhanh mỗi 5 giây (tự bỏ qua nếu webcam đang dùng cho Zoom/Meet). Nếu không thấy mặt bạn quá thời gian đặt trước, máy sẽ tự khóa.",
            style="Muted.TLabel",
            wraplength=360,
        ).pack(anchor="w", pady=(0, 8))

        self.auto_lock_var = tk.BooleanVar(
            value=bool(self.cfg.get("auto_lock_enabled", False))
        )
        tk.Checkbutton(
            card2,
            text="Bật tự động khóa máy khi rời khỏi bàn",
            variable=self.auto_lock_var,
            bg=BG_CARD,
            fg=FG_TEXT,
            selectcolor=BG_INPUT,
            activebackground=BG_CARD,
            activeforeground=FG_TEXT,
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w", pady=(0, 6))

        row_abs = ttk.Frame(card2, style="Card.TFrame")
        row_abs.pack(fill="x", pady=(0, 10))
        ttk.Label(
            row_abs, text="Tự khóa sau khi vắng mặt (giây):", style="Card.TLabel"
        ).pack(side="left", padx=(0, 8))
        self.absence_sec_var = tk.IntVar(
            value=int(self.cfg.get("auto_lock_absence_sec", 60))
        )
        tk.Spinbox(
            row_abs,
            from_=15,
            to=600,
            increment=15,
            textvariable=self.absence_sec_var,
            width=5,
            bg=BG_INPUT,
            fg=FG_TEXT,
            buttonbackground=BG_INPUT,
            relief="flat",
        ).pack(side="left")

        ttk.Button(
            card2,
            text="Lưu cài đặt nâng cao",
            style="Accent.TButton",
            command=self._save_advanced_settings,
        ).pack(anchor="w")

    def _build_email_tab(self, parent: ttk.Frame) -> None:
        card = ttk.Frame(parent, style="Card.TFrame", padding=14)
        card.pack(fill="both", expand=True, pady=(6, 0))

        ttk.Label(
            card,
            text="Cảnh báo Email khi phát hiện giả mạo",
            style="CardTitle.TLabel",
        ).pack(anchor="w")
        ttk.Label(
            card,
            text="Khi AI phát hiện ai đó dùng ảnh điện thoại/ảnh in trước webcam, hệ thống sẽ hủy quét ngay, lưu ảnh và gửi email đính kèm ảnh bằng chứng cho bạn.",
            style="Muted.TLabel",
            wraplength=360,
        ).pack(anchor="w", pady=(4, 10))

        self.email_enabled_var = tk.BooleanVar(
            value=bool(self.cfg.get("email_alert_enabled", False))
        )
        tk.Checkbutton(
            card,
            text="Bật gửi Email cảnh báo kèm ảnh giả mạo",
            variable=self.email_enabled_var,
            bg=BG_CARD,
            fg=FG_TEXT,
            selectcolor=BG_INPUT,
            activebackground=BG_CARD,
            activeforeground=FG_TEXT,
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w", pady=(0, 10))

        form = ttk.Frame(card, style="Card.TFrame")
        form.pack(fill="x")
        form.columnconfigure(1, weight=1)

        self.smtp_host_var = tk.StringVar(value=str(self.cfg.get("smtp_host", "smtp.gmail.com")))
        self.smtp_port_var = tk.IntVar(value=int(self.cfg.get("smtp_port", 587)))
        self.sender_email_var = tk.StringVar(value=str(self.cfg.get("sender_email", "")))
        self.recipient_email_var = tk.StringVar(value=str(self.cfg.get("recipient_email", "")))
        self.email_pass_var = tk.StringVar(value="")

        fields = [
            ("SMTP Host:", self.smtp_host_var, False),
            ("SMTP Port:", self.smtp_port_var, False),
            ("Email gửi:", self.sender_email_var, False),
            ("Email nhận:", self.recipient_email_var, False),
            ("App Password:", self.email_pass_var, True),
        ]
        for idx, (label, var, is_pwd) in enumerate(fields):
            ttk.Label(form, text=label, style="Card.TLabel").grid(
                row=idx, column=0, sticky="w", pady=4, padx=(0, 8)
            )
            tk.Entry(
                form,
                textvariable=var,
                show="•" if is_pwd else "",
                bg=BG_INPUT,
                fg=FG_TEXT,
                insertbackground=FG_TEXT,
                relief="flat",
                font=("Segoe UI", 9),
            ).grid(row=idx, column=1, sticky="ew", pady=4, ipady=4)

        self.email_pwd_status = tk.StringVar(
            value="Đã lưu App Password mã hóa DPAPI."
            if has_email_password()
            else "Chưa lưu App Password."
        )
        ttk.Label(card, textvariable=self.email_pwd_status, style="Muted.TLabel").pack(
            anchor="w", pady=(8, 8)
        )

        btns = ttk.Frame(card, style="Card.TFrame")
        btns.pack(fill="x", pady=(0, 12))
        ttk.Button(
            btns, text="Lưu cấu hình Email", style="Accent.TButton", command=self._save_email_cfg
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            btns, text="Gửi Email thử nghiệm", style="Secondary.TButton", command=self._test_email
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            btns, text="Xóa mật khẩu", style="Danger.TButton", command=self._clear_email_pwd
        ).pack(side="right")

        tip = (
            "Hướng dẫn nhanh với Gmail:\n"
            "1. Bật Xác minh 2 bước (2-Step Verification) trong tài khoản Google.\n"
            "2. Vào Google Account -> Bảo mật -> Mật khẩu ứng dụng (App Passwords).\n"
            "3. Tạo mật khẩu ứng dụng 16 ký tự và dán vào ô 'App Password' ở trên.\n"
            "4. Mật khẩu được mã hóa bằng Windows DPAPI (LocalMachine) tương tự mật khẩu đăng nhập."
        )
        tk.Label(
            card,
            text=tip,
            bg=BG_INPUT,
            fg=FG_MUTED,
            justify="left",
            anchor="w",
            wraplength=350,
            padx=10,
            pady=10,
            font=("Segoe UI", 8),
        ).pack(fill="x", pady=(4, 0))

    def _init_engine_bg(self) -> None:
        try:
            eng = FaceEngine2D(
                cosine_threshold=float(self.cfg.get("cosine_threshold", 0.45)),
                fas_threshold=float(self.cfg.get("fas_threshold", 0.65)),
            )
            self.engine = eng
            self.after(0, self._on_engine_ready)
        except Exception as exc:
            self.after(0, lambda: self.status_var.set(f"Lỗi khởi tạo model: {exc}"))

    def _on_engine_ready(self) -> None:
        assert self.engine is not None
        self.face_info_var.set(
            f"Số mẫu khuôn mặt đã đăng ký: {self.engine.enrolled_count()} | AI Anti-Spoofing: Sẵn sàng"
        )
        self.integrity_var.set(f"HMAC-SHA256: {self.engine.integrity_message}")
        self.status_var.set("YuNet + SFace + MiniFASNetV2/V1SE + HMAC-SHA256 đã sẵn sàng.")

    def _toggle_camera(self) -> None:
        if self.camera_running:
            self._stop_camera()
        else:
            self._start_camera()

    def _start_camera(self) -> None:
        if self.engine is None:
            messagebox.showinfo("Đang tải", "Vui lòng đợi mô hình AI tải xong.")
            return
        idx = int(self.cam_idx_var.get())
        cap = cv2.VideoCapture(idx, cv2.CAP_DSHOW)
        if not cap.isOpened():
            cap = cv2.VideoCapture(idx)
        if not cap.isOpened():
            messagebox.showerror("Lỗi Webcam", f"Không thể mở webcam (index {idx}).")
            return
        cap.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
        cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
        self.cap = cap
        self.camera_running = True
        self.btn_cam.config(text="Tắt Webcam")
        self.status_var.set(f"Webcam #{idx} đang chạy kèm AI Anti-Spoofing trực tiếp.")
        self._update_camera_frame()

    def _stop_camera(self) -> None:
        self.camera_running = False
        self._burst_remaining = 0
        if self.cap is not None:
            self.cap.release()
            self.cap = None
        self.btn_cam.config(text="Bật Webcam")
        self.video_label.config(
            image="",
            text="Webcam đang tắt\nBấm 'Bật Webcam' để xem trước, đăng ký mặt thật hoặc thử giơ ảnh điện thoại để kiểm tra AI chống giả mạo",
        )
        self.status_var.set("Đã tắt webcam.")

    def _update_camera_frame(self) -> None:
        if not self.camera_running or self.cap is None:
            return
        ok, frame = self.cap.read()
        if ok and frame is not None:
            frame = cv2.flip(frame, 1)
            self.last_frame = frame.copy()
            display = frame.copy()

            if self.engine is not None:
                self.engine.cosine_threshold = float(self.thresh_var.get())
                self.engine.fas.real_threshold = float(self.fas_var.get())
                res = self.engine.match_frame(frame, run_fas=True)
                if res.bbox is not None:
                    x, y, w, h = res.bbox
                    if not res.fas_is_real:
                        color = (50, 50, 240)  # Red BGR
                        label = f"SPOOF / GIA MAO ({res.fas_real_prob*100:.0f}%)"
                    elif res.matched:
                        color = (34, 197, 94)  # Green BGR
                        label = f"REAL {res.fas_real_prob*100:.0f}% | MATCH ({res.score:.2f})"
                    else:
                        color = (59, 130, 246) if self.engine.enrolled_count() == 0 else (30, 165, 245)
                        label = (
                            f"REAL {res.fas_real_prob*100:.0f}% | Score {res.score:.2f}"
                            if self.engine.enrolled_count() > 0
                            else f"REAL {res.fas_real_prob*100:.0f}%"
                        )
                    cv2.rectangle(display, (x, y), (x + w, y + h), color, 2)
                    cv2.putText(
                        display,
                        label,
                        (x, max(24, y - 8)),
                        cv2.FONT_HERSHEY_SIMPLEX,
                        0.60,
                        color,
                        2,
                    )

                if self._burst_remaining > 0:
                    ok_e, msg_e = self.engine.enroll_from_frame(frame)
                    if ok_e:
                        self._burst_remaining -= 1
                        self.face_info_var.set(
                            f"Số mẫu khuôn mặt đã đăng ký: {self.engine.enrolled_count()} | AI Anti-Spoofing: Sẵn sàng"
                        )
                        self.status_var.set(
                            f"{msg_e} (còn {self._burst_remaining} mẫu...)"
                            if self._burst_remaining > 0
                            else "Đã hoàn tất chụp 5 mẫu khuôn mặt thật!"
                        )
                    else:
                        self.status_var.set(msg_e)

            rgb = cv2.cvtColor(display, cv2.COLOR_BGR2RGB)
            img = Image.fromarray(rgb)
            img.thumbnail((560, 440))
            self._photo_img = ImageTk.PhotoImage(image=img)
            self.video_label.config(image=self._photo_img, text="")

        self.after(45, self._update_camera_frame)

    def _enroll_single(self) -> None:
        if not self.camera_running or self.last_frame is None or self.engine is None:
            messagebox.showwarning("Chưa bật webcam", "Hãy bật webcam trước khi chụp mẫu.")
            return
        ok, msg = self.engine.enroll_from_frame(self.last_frame)
        self.face_info_var.set(
            f"Số mẫu khuôn mặt đã đăng ký: {self.engine.enrolled_count()} | AI Anti-Spoofing: Sẵn sàng"
        )
        self.status_var.set(msg)
        if not ok:
            messagebox.showwarning("Không thể đăng ký", msg)

    def _enroll_burst(self) -> None:
        if not self.camera_running or self.engine is None:
            messagebox.showwarning("Chưa bật webcam", "Hãy bật webcam trước khi chụp mẫu.")
            return
        self._burst_remaining = 5
        self.status_var.set("Đang chụp 5 mẫu khuôn mặt thật... Giữ mặt trong khung hình.")

    def _clear_faces(self) -> None:
        if self.engine is None:
            return
        if messagebox.askyesno("Xác nhận", "Xóa toàn bộ mẫu khuôn mặt đã đăng ký?"):
            self.engine.clear_embeddings()
            self.face_info_var.set(
                "Số mẫu khuôn mặt đã đăng ký: 0 | AI Anti-Spoofing: Sẵn sàng"
            )
            self.status_var.set("Đã xóa toàn bộ dữ liệu khuôn mặt.")

    def _save_creds(self) -> None:
        user = self.user_var.get().strip()
        pwd = self.pass_var.get()
        dom = self.domain_var.get().strip() or "."
        if not user:
            messagebox.showwarning("Thiếu thông tin", "Vui lòng nhập Username Windows.")
            return
        try:
            save_credentials(user, pwd, dom)
            self.pass_var.set("")
            self.cred_status_var.set(f"Đã mã hóa DPAPI cho tài khoản '{dom}\\{user}'.")
            self.status_var.set("Đã lưu thông tin đăng nhập an toàn bằng DPAPI.")
        except Exception as exc:
            messagebox.showerror("Lỗi DPAPI", f"Không thể lưu thông tin: {exc}")

    def _clear_creds(self) -> None:
        if messagebox.askyesno("Xác nhận", "Xóa thông tin đăng nhập đã lưu?"):
            try:
                clear_credentials()
                self.cred_status_var.set("Chưa lưu mật khẩu đăng nhập.")
                self.status_var.set("Đã xóa thông tin đăng nhập.")
            except PermissionError:
                messagebox.showerror(
                    "Cần quyền Administrator",
                    "File mật khẩu đang được khóa bảo vệ (chỉ SYSTEM & Admin).\n"
                    "Hãy đóng app và mở lại bằng start_gui.bat (chọn Yes khi UAC hỏi).",
                )

    def _save_settings(self) -> None:
        self.cfg["security_level"] = self._sec_map.get(self.sec_level_var.get(), "high")
        self.cfg["camera_index"] = int(self.cam_idx_var.get())
        self.cfg["cosine_threshold"] = round(float(self.thresh_var.get()), 2)
        self.cfg["fas_threshold"] = round(float(self.fas_var.get()), 2)
        self.cfg["scan_timeout_sec"] = float(self.timeout_var.get())
        self.cfg["enabled"] = bool(self.enabled_var.get())
        self.cfg["save_intruder_photo"] = bool(self.intruder_var.get())
        try:
            save_config(self.cfg)
        except PermissionError:
            messagebox.showerror(
                "Cần quyền Administrator",
                "Không có quyền ghi config.json trong C:\\ProgramData\\WinFaceUnlock.\n"
                "Hãy mở lại ứng dụng bằng start_gui.bat với quyền Administrator.",
            )
            return
        if self.engine is not None:
            self.engine.cosine_threshold = self.cfg["cosine_threshold"]
            self.engine.fas.real_threshold = self.cfg["fas_threshold"]
        self.status_var.set(
            f"Đã lưu cài đặt (Mức bảo mật: {self.cfg['security_level'].upper()}, AI Real >= {self.cfg['fas_threshold']:.2f})."
        )

    def _save_advanced_settings(self) -> None:
        self.cfg["optical_flow_antispoof"] = bool(self.opt_flow_var.get())
        self.cfg["verify_logonui_caller"] = bool(self.verify_logonui_var.get())
        self.cfg["max_failed_attempts"] = int(self.max_fail_var.get())
        self.cfg["auto_lock_enabled"] = bool(self.auto_lock_var.get())
        self.cfg["auto_lock_absence_sec"] = int(self.absence_sec_var.get())
        try:
            save_config(self.cfg)
        except PermissionError:
            messagebox.showerror(
                "Cần quyền Administrator",
                "Hãy mở lại ứng dụng bằng start_gui.bat với quyền Administrator để lưu cài đặt.",
            )
            return
        self.status_var.set(
            f"Đã lưu cài đặt nâng cao (Khóa sau {self.cfg['max_failed_attempts']} lần sai, Auto-Lock: {'BẬT' if self.cfg['auto_lock_enabled'] else 'TẮT'})."
        )

    def _save_email_cfg(self) -> bool:
        try:
            port = int(self.smtp_port_var.get())
        except Exception:
            messagebox.showerror("Lỗi cổng SMTP", "SMTP Port phải là số nguyên (ví dụ: 587 hoặc 465).")
            return False

        self.cfg["email_alert_enabled"] = bool(self.email_enabled_var.get())
        self.cfg["smtp_host"] = self.smtp_host_var.get().strip() or "smtp.gmail.com"
        self.cfg["smtp_port"] = port
        self.cfg["sender_email"] = self.sender_email_var.get().strip()
        self.cfg["recipient_email"] = self.recipient_email_var.get().strip()
        try:
            save_config(self.cfg)
        except PermissionError:
            messagebox.showerror(
                "Cần quyền Administrator",
                "Không có quyền ghi cấu hình Email.\n"
                "Hãy đóng app và mở lại bằng start_gui.bat (chọn Yes khi UAC hỏi).",
            )
            return False

        pwd = self.email_pass_var.get().strip()
        if pwd:
            try:
                save_email_password(pwd)
                self.email_pass_var.set("")
                self.email_pwd_status.set("Đã lưu App Password mã hóa DPAPI.")
            except PermissionError:
                messagebox.showerror(
                    "Cần quyền Administrator",
                    "Không có quyền ghi file mật khẩu Email.\n"
                    "Hãy đóng app và mở lại bằng start_gui.bat (chọn Yes khi UAC hỏi).",
                )
                return False
            except Exception as exc:
                messagebox.showerror("Lỗi DPAPI", f"Không thể mã hóa mật khẩu Email: {exc}")
                return False
        self.status_var.set("Đã lưu cấu hình cảnh báo Email.")
        return True

    def _clear_email_pwd(self) -> None:
        try:
            clear_email_password()
            self.email_pwd_status.set("Chưa lưu App Password.")
            self.status_var.set("Đã xóa mật khẩu ứng dụng Email.")
        except PermissionError:
            messagebox.showerror(
                "Cần quyền Administrator",
                "Hãy đóng app và mở lại bằng start_gui.bat với quyền Administrator để xóa mật khẩu.",
            )

    def _test_email(self) -> None:
        if not self._save_email_cfg():
            return
        self.status_var.set("Đang gửi Email thử nghiệm...")

        def _worker():
            ok, msg = send_security_alert_email(reason="Test", image_path=None, is_test=True)
            self.after(0, lambda: self._on_test_email_done(ok, msg))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_test_email_done(self, ok: bool, msg: str) -> None:
        self.status_var.set(msg)
        if ok:
            messagebox.showinfo("Gửi Email thành công", msg)
        else:
            messagebox.showerror("Lỗi gửi Email", msg)

    def _open_intruder_folder(self) -> None:
        ensure_dirs()
        os.startfile(str(INTRUDER_DIR))

    def _refresh_service_status(self) -> None:
        def _check():
            try:
                resp = send_pipe_command("PING")
                ok = resp == "PONG"
            except Exception:
                ok = False
            self.after(0, lambda: self._update_service_badge(ok))

        threading.Thread(target=_check, daemon=True).start()
        self.after(4000, self._refresh_service_status)

    def _update_service_badge(self, running: bool) -> None:
        if running:
            self.service_badge.config(text="Service: Đang chạy (Online)", fg=SUCCESS)
        else:
            self.service_badge.config(text="Service: Chưa chạy (Offline)", fg=DANGER)

    def _test_service_scan(self) -> None:
        was_running = self.camera_running
        if was_running:
            self._stop_camera()
            time.sleep(0.3)

        self.status_var.set("Đang gửi lệnh TEST_SCAN tới Background Service...")

        def _worker():
            try:
                def _on_progress(msg: str) -> None:
                    self.after(0, lambda m=msg: self.status_var.set(f"[TEST_SCAN] {m}"))
                    self.after(
                        0,
                        lambda m=msg: self.video_label.config(
                            text=f"Đang kiểm thử bảo mật (AI + Liveness)...\n\n{m}"
                        ),
                    )

                resp = send_pipe_command("TEST_SCAN", progress_cb=_on_progress)
                self.after(0, lambda: self._on_test_scan_done(resp, was_running))
            except Exception as exc:
                self.after(
                    0,
                    lambda: self._on_test_scan_done(
                        f"FAIL\tKhông kết nối được Service ({exc}). Hãy chạy service trước.",
                        was_running,
                    ),
                )

        threading.Thread(target=_worker, daemon=True).start()

    def _on_test_scan_done(self, resp: str, restart_cam: bool) -> None:
        parts = resp.split("\t")
        if parts and parts[0] == "MATCH":
            msg = parts[2] if len(parts) > 2 else resp
            self.status_var.set(f"TEST_SCAN thành công: {msg}")
            messagebox.showinfo("Thành công", f"Service đã xác thực người thật!\n{msg}")
        else:
            msg = parts[1] if len(parts) > 1 else resp
            self.status_var.set(f"TEST_SCAN thất bại: {msg}")
            messagebox.showwarning("Bị chặn / Không khớp", msg)
        if restart_cam:
            self._start_camera()

    def _run_admin_script(self, script_name: str) -> None:
        script_path = PROJECT_DIR / "scripts" / script_name
        if not script_path.exists():
            messagebox.showerror("Thiếu script", f"Không tìm thấy {script_path}")
            return
        cmd = [
            "powershell",
            "-NoProfile",
            "-Command",
            f'Start-Process powershell -Verb RunAs -ArgumentList \'-NoProfile -ExecutionPolicy Bypass -File "{script_path}"\'',
        ]
        subprocess.Popen(cmd)
        self.status_var.set(f"Đã mở {script_name} với quyền Administrator.")

    def _on_close(self) -> None:
        self._stop_camera()
        self.destroy()


if __name__ == "__main__":
    app = WinFaceUnlockApp()
    app.mainloop()
