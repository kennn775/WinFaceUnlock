"""
Security Email Alert sender for WinFaceUnlock.
Sends SMTP alert emails (with optional JPEG intruder/spoof evidence attachment)
when a spoofing attempt or unauthorized unlock attempt is detected.
SMTP password is stored encrypted via Windows DPAPI.
"""

from __future__ import annotations

import datetime
import logging
import smtplib
import socket
import ssl
import threading
from email.message import EmailMessage
from pathlib import Path
from typing import Optional, Tuple

from cred_store import load_config, load_email_password

logger = logging.getLogger("WinFaceService")


def _authenticate(server: smtplib.SMTP, sender: str, password: str) -> None:
    """
    Authenticate cleanly using AUTH PLAIN when advertised.
    Avoids Python smtplib's fallback loop (PLAIN -> LOGIN on a closed Gmail socket)
    which masks 535 BadCredentials as 'Connection unexpectedly closed'.
    """
    auth_str = server.esmtp_features.get("auth", "").upper()
    if "PLAIN" in auth_str:
        server.auth("PLAIN", lambda challenge=None: f"\0{sender}\0{password}", initial_response_ok=True)
    else:
        server.login(sender, password)


def _send_via_smtp(
    smtp_host: str,
    smtp_port: int,
    sender: str,
    password: str,
    msg: EmailMessage,
) -> None:
    ctx = ssl.create_default_context()
    if smtp_port == 465:
        with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=20, context=ctx) as server:
            server.ehlo()
            _authenticate(server, sender, password)
            server.send_message(msg)
    else:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=20) as server:
            server.ehlo()
            server.starttls(context=ctx)
            server.ehlo()
            _authenticate(server, sender, password)
            server.send_message(msg)


def send_security_alert_email(
    reason: str,
    image_path: Optional[Path] = None,
    is_test: bool = False,
) -> Tuple[bool, str]:
    """Synchronously send an alert email using saved SMTP config and DPAPI password."""
    cfg = load_config()
    if not is_test and not cfg.get("email_alert_enabled", False):
        return False, "Cảnh báo Email đang tắt."

    smtp_host = str(cfg.get("smtp_host", "smtp.gmail.com")).strip()
    smtp_port = int(cfg.get("smtp_port", 587))
    sender = str(cfg.get("sender_email", "")).strip()
    recipient = str(cfg.get("recipient_email", "")).strip() or sender

    if not smtp_host or not sender or not recipient:
        return False, "Thiếu thông tin SMTP Host / Email gửi / Email nhận."

    try:
        app_password = load_email_password()
    except Exception as exc:
        return False, f"Không thể giải mã mật khẩu Email DPAPI: {exc}"

    if not app_password:
        return False, "Chưa lưu Mật khẩu ứng dụng (App Password) cho Email."

    # Gmail App Passwords are often copied with spaces ("xxxx xxxx xxxx xxxx"); strip whitespace
    if "gmail.com" in smtp_host.lower():
        app_password = "".join(app_password.split())

    pc_name = socket.gethostname()
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    msg = EmailMessage()
    if is_test:
        msg["Subject"] = f"[WinFaceUnlock] Kiểm thử gửi Email cảnh báo thành công ({pc_name})"
        body = (
            f"Xin chào,\n\n"
            f"Đây là email kiểm thử từ phần mềm WinFaceUnlock trên máy tính: {pc_name}.\n"
            f"Thời gian: {now_str}\n\n"
            f"Cấu hình cảnh báo bảo mật qua Email của bạn đã hoạt động chính xác. "
            f"Khi phát hiện hành vi dùng ảnh giả mạo trước webcam, hệ thống sẽ tự động gửi ảnh bằng chứng tới địa chỉ này.\n"
        )
    else:
        msg["Subject"] = f"[WinFaceUnlock CẢNH BÁO] Phát hiện giả mạo khuôn mặt trên {pc_name}"
        body = (
            f"CẢNH BÁO BẢO MẬT TỪ WINFACEUNLOCK\n"
            f"=================================\n"
            f"Máy tính : {pc_name}\n"
            f"Thời gian: {now_str}\n"
            f"Chi tiết : {reason}\n\n"
            f"Hệ thống đã tự động hủy phiên mở khóa và lưu ảnh bằng chứng (đính kèm bên dưới nếu có).\n"
        )

    msg["From"] = sender
    msg["To"] = recipient
    msg.set_content(body)

    if image_path is not None and image_path.exists():
        try:
            img_bytes = image_path.read_bytes()
            msg.add_attachment(
                img_bytes,
                maintype="image",
                subtype="jpeg",
                filename=image_path.name,
            )
        except Exception as exc:
            logger.warning("Failed to attach image %s: %s", image_path, exc)

    try:
        _send_via_smtp(smtp_host, smtp_port, sender, app_password, msg)
        return True, f"Đã gửi email cảnh báo tới {recipient}."
    except smtplib.SMTPAuthenticationError:
        return (
            False,
            "Sai Email hoặc App Password (Gmail từ chối đăng nhập). "
            "Hãy kiểm tra lại Mật khẩu ứng dụng 16 ký tự của tài khoản Google.",
        )
    except (smtplib.SMTPServerDisconnected, OSError) as first_exc:
        # Automatic fallback between 587 (STARTTLS) and 465 (SMTP_SSL) for Gmail
        alt_port = 465 if smtp_port == 587 else (587 if smtp_port == 465 else None)
        if alt_port is not None:
            try:
                _send_via_smtp(smtp_host, alt_port, sender, app_password, msg)
                return True, f"Đã gửi email cảnh báo tới {recipient} (qua cổng dự phòng {alt_port})."
            except smtplib.SMTPAuthenticationError:
                return (
                    False,
                    "Sai Email hoặc App Password (Gmail từ chối đăng nhập). "
                    "Hãy kiểm tra lại Mật khẩu ứng dụng 16 ký tự của tài khoản Google.",
                )
            except Exception as second_exc:
                return (
                    False,
                    f"Lỗi kết nối SMTP trên cả cổng {smtp_port} ({first_exc}) và {alt_port} ({second_exc}). "
                    "Kiểm tra tường lửa / phần mềm diệt virus hoặc mạng.",
                )
        return False, f"Lỗi kết nối SMTP: {first_exc}"
    except Exception as exc:
        return False, f"Lỗi gửi Email SMTP: {exc}"


def send_security_alert_async(
    reason: str,
    image_path: Optional[Path] = None,
) -> None:
    """Fire-and-forget background email sender so Lock Screen never blocks."""

    def _worker() -> None:
        ok, info = send_security_alert_email(reason=reason, image_path=image_path, is_test=False)
        if ok:
            logger.info("Email alert sent: %s", info)
        else:
            logger.warning("Email alert skipped/failed: %s", info)

    threading.Thread(target=_worker, daemon=True).start()
