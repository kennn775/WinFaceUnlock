# WinFaceUnlock — Mở khóa Windows bằng khuôn mặt 2D (Webcam thường)

Phần mềm tích hợp trực tiếp vào **Windows Lock Screen** (màn hình đăng nhập/khóa Windows) sử dụng kiến trúc lai giữa **Windows Credential Provider V2 (C++ COM DLL)** và **Engine nhận diện khuôn mặt 2D bằng Python (OpenCV YuNet + SFace)**.

## Kiến trúc hệ thống
1. **C++ Windows Credential Provider (`credential_provider/WinFaceCredentialProvider.dll`)**:
   - Hiển thị tùy chọn **Face Unlock (2D Webcam)** ngay trên màn hình khóa/đăng nhập Windows (`CPUS_LOGON` & `CPUS_UNLOCK_WORKSTATION`), chạy song song với Password/PIN mặc định.
   - Giao tiếp qua Named Pipe cục bộ `\\.\pipe\WinFaceUnlockPipe` với service Python.
   - Tự động đóng gói thông tin đăng nhập (`CredPackAuthenticationBufferW` + `Negotiate`) và mở khóa Windows khi nhận diện khớp.
2. **Python Background Service (`python/face_service.py`)**:
   - Chạy dưới quyền `SYSTEM` (qua Windows Scheduled Task) để có thể hoạt động ngay cả trước khi đăng nhập.
   - Sử dụng **OpenCV YuNet** (phát hiện khuôn mặt) + **SFace** (so khớp đặc trưng khuôn mặt 128-D theo Cosine Similarity) qua webcam 2D thông thường.
3. **Python Management GUI (`python/app_gui.py`)**:
   - Xem trước webcam trực tiếp, đăng ký mẫu khuôn mặt 2D (1 mẫu hoặc chụp nhanh 5 mẫu).
   - Mã hóa mật khẩu Windows an toàn bằng **Windows DPAPI (`CryptProtectData` - LocalMachine)** và lưu tại `C:\ProgramData\WinFaceUnlock\credentials.dat`.
   - Điều chỉnh ngưỡng nhận diện, camera index, thời gian quét, và cài/gỡ Credential Provider chỉ với 1 nút bấm.

## Hướng dẫn sử dụng nhanh
1. **Mở ứng dụng quản lý**: Chạy `start_gui.bat`.
2. **Đăng ký khuôn mặt 2D**:
   - Bấm **Bật Webcam** -> nhìn vào camera -> bấm **Chụp nhanh 5 mẫu** (xoay nhẹ mặt các góc tự nhiên để nhận diện ổn định hơn).
3. **Nhập tài khoản Windows**:
   - Điền **Username** và **Mật khẩu Windows thực** (lưu ý: nhập mật khẩu tài khoản Windows, *không phải* mã PIN Hello) -> bấm **Lưu tài khoản**.
4. **Cài đặt vào Windows Lock Screen**:
   - Bấm **Cài Credential Provider (Admin)** (hoặc chạy `scripts/install_provider.ps1` bằng quyền Administrator).
   - Kiểm tra góc trên phải ứng dụng báo `Service: Đang chạy (Online)` và bấm **Kiểm thử quét qua Background Service (TEST_SCAN)** để xác nhận hoạt động trơn tru.
5. **Thử mở khóa**:
   - Nhấn `Win + L` để khóa máy -> chọn **Sign-in options** -> chọn **Face Unlock (2D Webcam)** -> nhìn vào webcam để tự động mở khóa!

## An toàn & Khôi phục
- Password / PIN mặc định của Windows **không bao giờ bị tắt**, bạn luôn có thể chuyển về đăng nhập bằng mật khẩu/PIN nếu webcam lỗi hoặc thiếu sáng.
- Để gỡ bỏ hoàn toàn: bấm **Gỡ bỏ (Admin)** trong ứng dụng hoặc chạy `scripts/uninstall_provider.ps1` với quyền Administrator.
- Lưu ý bảo mật: Do dùng ảnh 2D qua webcam thường (không có cảm biến hồng ngoại 3D và không bật anti-spoofing), phần mềm hướng tới sự tiện lợi cá nhân và có thể bị đánh lừa bởi ảnh chụp rõ nét.
