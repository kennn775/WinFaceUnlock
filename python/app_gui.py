"""
WinFaceUnlock - 2D Face Unlock Management GUI (Tkinter).
Allows enrolling 2D face samples from a standard webcam, encrypting Windows
credentials via DPAPI, tuning recognition settings, and installing/uninstalling
the Windows Credential Provider.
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
    has_credentials,
    load_config,
    load_credentials,
    save_config,
    save_credentials,
)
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
        self.title("WinFaceUnlock — Mở khóa Windows bằng khuôn mặt 2D (Bảo mật cao)")
        self.geometry("1080x780")
        self.minsize(1000, 720)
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

        # Load ONNX models in background so UI opens immediately
        self.status_var.set("Đang khởi tạo mô hình nhận diện khuôn mặt 2D (YuNet + SFace)...")
        threading.Thread(target=self._init_engine_bg, daemon=True).start()
        self.after(1000, self._refresh_service_status)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _setup_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background=BG_DARK)
        style.configure("Card.TFrame", background=BG_CARD)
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
            font=("Segoe UI", 10, "bold"),
            padding=(12, 7),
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
        # Top Header
        header = ttk.Frame(self, padding=(20, 14, 20, 8))
        header.pack(fill="x")
        ttk.Label(header, text="WinFaceUnlock (2D Webcam)", style="Header.TLabel").pack(
            side="left"
        )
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

        # Main 2-column layout
        body = ttk.Frame(self, padding=(20, 6, 20, 10))
        body.pack(fill="both", expand=True)
        body.columnconfigure(0, weight=3)
        body.columnconfigure(1, weight=2)
        body.rowconfigure(0, weight=1)

        # LEFT: Camera Preview & Enrollment
        left_card = ttk.Frame(body, style="Card.TFrame", padding=14)
        left_card.grid(row=0, column=0, sticky="nsew", padx=(0, 12))

        ttk.Label(
            left_card, text="Webcam 2D & Đăng ký khuôn mặt", style="CardTitle.TLabel"
        ).pack(anchor="w")
        self.face_info_var = tk.StringVar(value="Số mẫu đã đăng ký: 0")
        ttk.Label(
            left_card, textvariable=self.face_info_var, style="Muted.TLabel"
        ).pack(anchor="w", pady=(2, 8))

        self.video_label = tk.Label(
            left_card,
            text="Webcam đang tắt\nBấm 'Bật Webcam' để xem trước và đăng ký khuôn mặt",
            bg="#0b0d12",
            fg=FG_MUTED,
            font=("Segoe UI", 10),
            width=64,
            height=20,
        )
        self.video_label.pack(fill="both", expand=True, pady=(0, 10))

        cam_btns = ttk.Frame(left_card, style="Card.TFrame")
        cam_btns.pack(fill="x", pady=(0, 6))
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

        # RIGHT: Credentials, Settings & Lock Screen Integration
        right_col = ttk.Frame(body)
        right_col.grid(row=0, column=1, sticky="nsew")

        # Card 1: Windows Credentials
        cred_card = ttk.Frame(right_col, style="Card.TFrame", padding=14)
        cred_card.pack(fill="x", pady=(0, 12))
        ttk.Label(
            cred_card, text="1. Tài khoản Windows (Mã hóa DPAPI)", style="CardTitle.TLabel"
        ).pack(anchor="w")
        ttk.Label(
            cred_card,
            text="Mật khẩu Windows thực (không phải PIN) để tự mở khóa khi nhận diện khớp.",
            style="Muted.TLabel",
            wraplength=340,
        ).pack(anchor="w", pady=(2, 8))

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
        form.pack(fill="x")
        form.columnconfigure(1, weight=1)

        ttk.Label(form, text="Domain:", style="Card.TLabel").grid(
            row=0, column=0, sticky="w", pady=3, padx=(0, 8)
        )
        self.domain_var = tk.StringVar(value=default_domain)
        tk.Entry(
            form,
            textvariable=self.domain_var,
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_TEXT,
            relief="flat",
            font=("Segoe UI", 10),
        ).grid(row=0, column=1, sticky="ew", pady=3, ipady=4)

        ttk.Label(form, text="Username:", style="Card.TLabel").grid(
            row=1, column=0, sticky="w", pady=3, padx=(0, 8)
        )
        self.user_var = tk.StringVar(value=default_user)
        tk.Entry(
            form,
            textvariable=self.user_var,
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_TEXT,
            relief="flat",
            font=("Segoe UI", 10),
        ).grid(row=1, column=1, sticky="ew", pady=3, ipady=4)

        ttk.Label(form, text="Mật khẩu:", style="Card.TLabel").grid(
            row=2, column=0, sticky="w", pady=3, padx=(0, 8)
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
            font=("Segoe UI", 10),
        ).grid(row=2, column=1, sticky="ew", pady=3, ipady=4)

        self.cred_status_var = tk.StringVar(
            value="Đã lưu mật khẩu mã hóa DPAPI."
            if has_credentials()
            else "Chưa lưu mật khẩu đăng nhập."
        )
        ttk.Label(
            cred_card, textvariable=self.cred_status_var, style="Muted.TLabel"
        ).pack(anchor="w", pady=(6, 6))

        cred_btns = ttk.Frame(cred_card, style="Card.TFrame")
        cred_btns.pack(fill="x")
        ttk.Button(
            cred_btns,
            text="Lưu tài khoản",
            style="Accent.TButton",
            command=self._save_creds,
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            cred_btns,
            text="Xóa mật khẩu",
            style="Secondary.TButton",
            command=self._clear_creds,
        ).pack(side="left")

        # Card 2: Recognition & Security Settings
        cfg_card = ttk.Frame(right_col, style="Card.TFrame", padding=14)
        cfg_card.pack(fill="x", pady=(0, 12))
        ttk.Label(
            cfg_card, text="2. Cài đặt nhận diện & Bảo mật chống giả mạo", style="CardTitle.TLabel"
        ).pack(anchor="w", pady=(0, 6))

        sgrid = ttk.Frame(cfg_card, style="Card.TFrame")
        sgrid.pack(fill="x")
        sgrid.columnconfigure(1, weight=1)

        self._sec_map = {
            "Cao (Khuyên dùng) — Quay đầu 3D ngẫu nhiên": "high",
            "Rất cao — Liveness chặt + Chống giả mạo mạnh": "strict",
            "Cơ bản — Chỉ so khớp 2D nhanh": "basic",
        }
        self._sec_rev = {v: k for k, v in self._sec_map.items()}
        cur_sec = str(self.cfg.get("security_level", "high"))

        ttk.Label(sgrid, text="Mức bảo mật:", style="Card.TLabel").grid(
            row=0, column=0, sticky="w", pady=3, padx=(0, 8)
        )
        self.sec_level_var = tk.StringVar(
            value=self._sec_rev.get(cur_sec, self._sec_rev["high"])
        )
        sec_cb = ttk.Combobox(
            sgrid,
            textvariable=self.sec_level_var,
            values=list(self._sec_map.keys()),
            state="readonly",
            font=("Segoe UI", 9),
        )
        sec_cb.grid(row=0, column=1, sticky="ew", pady=3)

        ttk.Label(sgrid, text="Camera Index:", style="Card.TLabel").grid(
            row=1, column=0, sticky="w", pady=3, padx=(0, 8)
        )
        self.cam_idx_var = tk.IntVar(value=int(self.cfg.get("camera_index", 0)))
        tk.Spinbox(
            sgrid,
            from_=0,
            to=5,
            textvariable=self.cam_idx_var,
            width=6,
            bg=BG_INPUT,
            fg=FG_TEXT,
            buttonbackground=BG_INPUT,
            relief="flat",
        ).grid(row=1, column=1, sticky="w", pady=3)

        ttk.Label(sgrid, text="Ngưỡng khớp:", style="Card.TLabel").grid(
            row=2, column=0, sticky="w", pady=3, padx=(0, 8)
        )
        self.thresh_var = tk.DoubleVar(value=float(self.cfg.get("cosine_threshold", 0.45)))
        thresh_row = ttk.Frame(sgrid, style="Card.TFrame")
        thresh_row.grid(row=2, column=1, sticky="ew", pady=3)
        ttk.Scale(
            thresh_row,
            from_=0.30,
            to=0.65,
            variable=self.thresh_var,
            command=lambda _: self.thresh_lbl.config(
                text=f"{self.thresh_var.get():.2f}"
            ),
        ).pack(side="left", fill="x", expand=True)
        self.thresh_lbl = ttk.Label(
            thresh_row, text=f"{self.thresh_var.get():.2f}", style="Card.TLabel", width=5
        )
        self.thresh_lbl.pack(side="right", padx=(6, 0))

        ttk.Label(sgrid, text="Timeout quét (s):", style="Card.TLabel").grid(
            row=3, column=0, sticky="w", pady=3, padx=(0, 8)
        )
        self.timeout_var = tk.DoubleVar(value=float(self.cfg.get("scan_timeout_sec", 12.0)))
        tk.Spinbox(
            sgrid,
            from_=5,
            to=25,
            increment=1,
            textvariable=self.timeout_var,
            width=6,
            bg=BG_INPUT,
            fg=FG_TEXT,
            buttonbackground=BG_INPUT,
            relief="flat",
        ).grid(row=3, column=1, sticky="w", pady=3)

        self.enabled_var = tk.BooleanVar(value=bool(self.cfg.get("enabled", True)))
        tk.Checkbutton(
            cfg_card,
            text="Bật mở khóa bằng khuôn mặt trên màn hình khóa",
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
            text="Lưu ảnh cảnh báo khi mở khóa sai / nghi ngờ giả mạo",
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
            cfg_btns,
            text="Lưu cài đặt",
            style="Secondary.TButton",
            command=self._save_settings,
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            cfg_btns,
            text="Xem ảnh cảnh báo",
            style="Secondary.TButton",
            command=self._open_intruder_folder,
        ).pack(side="left")

        # Card 3: Lock Screen Provider Integration
        sys_card = ttk.Frame(right_col, style="Card.TFrame", padding=14)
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
        ).pack(fill="x", pady=(4, 0))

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

    def _init_engine_bg(self) -> None:
        try:
            eng = FaceEngine2D(cosine_threshold=float(self.cfg.get("cosine_threshold", 0.40)))
            self.engine = eng
            self.after(0, self._on_engine_ready)
        except Exception as exc:
            self.after(0, lambda: self.status_var.set(f"Lỗi khởi tạo model: {exc}"))

    def _on_engine_ready(self) -> None:
        assert self.engine is not None
        self.face_info_var.set(f"Số mẫu khuôn mặt đã đăng ký: {self.engine.enrolled_count()}")
        self.status_var.set("Mô hình YuNet + SFace đã sẵn sàng.")

    def _toggle_camera(self) -> None:
        if self.camera_running:
            self._stop_camera()
        else:
            self._start_camera()

    def _start_camera(self) -> None:
        if self.engine is None:
            messagebox.showinfo("Đang tải", "Vui lòng đợi mô hình nhận diện tải xong.")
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
        self.status_var.set(f"Webcam #{idx} đang chạy.")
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
            text="Webcam đang tắt\nBấm 'Bật Webcam' để xem trước và đăng ký khuôn mặt",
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
                res = self.engine.match_frame(frame)
                if res.bbox is not None:
                    x, y, w, h = res.bbox
                    color = (34, 197, 94) if res.matched else (59, 130, 246)
                    if self.engine.enrolled_count() > 0 and not res.matched:
                        color = (68, 68, 239)
                    cv2.rectangle(display, (x, y), (x + w, y + h), color, 2)
                    label = (
                        f"MATCH ({res.score:.2f})"
                        if res.matched
                        else (
                            f"Score: {res.score:.2f}"
                            if self.engine.enrolled_count() > 0
                            else "Face detected"
                        )
                    )
                    cv2.putText(
                        display,
                        label,
                        (x, max(22, y - 8)),
                        cv2.FONT_HERSHEY_SIMPLEX,
                        0.65,
                        color,
                        2,
                    )

                if self._burst_remaining > 0:
                    ok_e, msg_e = self.engine.enroll_from_frame(frame)
                    if ok_e:
                        self._burst_remaining -= 1
                        self.face_info_var.set(
                            f"Số mẫu khuôn mặt đã đăng ký: {self.engine.enrolled_count()}"
                        )
                        self.status_var.set(
                            f"{msg_e} (còn {self._burst_remaining} mẫu...)"
                            if self._burst_remaining > 0
                            else "Đã hoàn tất chụp 5 mẫu khuôn mặt!"
                        )

            rgb = cv2.cvtColor(display, cv2.COLOR_BGR2RGB)
            img = Image.fromarray(rgb)
            img.thumbnail((560, 420))
            self._photo_img = ImageTk.PhotoImage(image=img)
            self.video_label.config(image=self._photo_img, text="")

        self.after(40, self._update_camera_frame)

    def _enroll_single(self) -> None:
        if not self.camera_running or self.last_frame is None or self.engine is None:
            messagebox.showwarning("Chưa bật webcam", "Hãy bật webcam trước khi chụp mẫu.")
            return
        ok, msg = self.engine.enroll_from_frame(self.last_frame)
        self.face_info_var.set(f"Số mẫu khuôn mặt đã đăng ký: {self.engine.enrolled_count()}")
        self.status_var.set(msg)
        if not ok:
            messagebox.showwarning("Chưa nhận diện được", msg)

    def _enroll_burst(self) -> None:
        if not self.camera_running or self.engine is None:
            messagebox.showwarning("Chưa bật webcam", "Hãy bật webcam trước khi chụp mẫu.")
            return
        self._burst_remaining = 5
        self.status_var.set("Đang chụp 5 mẫu khuôn mặt... Hãy giữ mặt trong khung hình.")

    def _clear_faces(self) -> None:
        if self.engine is None:
            return
        if messagebox.askyesno("Xác nhận", "Xóa toàn bộ mẫu khuôn mặt đã đăng ký?"):
            self.engine.clear_embeddings()
            self.face_info_var.set("Số mẫu khuôn mặt đã đăng ký: 0")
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
            clear_credentials()
            self.cred_status_var.set("Chưa lưu mật khẩu đăng nhập.")
            self.status_var.set("Đã xóa thông tin đăng nhập.")

    def _save_settings(self) -> None:
        self.cfg["security_level"] = self._sec_map.get(self.sec_level_var.get(), "high")
        self.cfg["camera_index"] = int(self.cam_idx_var.get())
        self.cfg["cosine_threshold"] = round(float(self.thresh_var.get()), 2)
        self.cfg["scan_timeout_sec"] = float(self.timeout_var.get())
        self.cfg["enabled"] = bool(self.enabled_var.get())
        self.cfg["save_intruder_photo"] = bool(self.intruder_var.get())
        save_config(self.cfg)
        if self.engine is not None:
            self.engine.cosine_threshold = self.cfg["cosine_threshold"]
        self.status_var.set(
            f"Đã lưu cài đặt (Mức bảo mật: {self.cfg['security_level'].upper()})."
        )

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
                    self.after(0, lambda m=msg: self.video_label.config(text=f"Đang kiểm thử bảo mật...\n\n{m}"))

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
            messagebox.showinfo("Thành công", f"Service đã nhận diện khớp khuôn mặt!\n{msg}")
        else:
            msg = parts[1] if len(parts) > 1 else resp
            self.status_var.set(f"TEST_SCAN thất bại: {msg}")
            messagebox.showwarning("Không khớp / Lỗi", msg)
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
