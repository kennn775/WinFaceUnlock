# WinFaceUnlock — Mở khóa Windows bằng khuôn mặt 2D (AI Anti-Spoofing)

Phần mềm mở khóa trực tiếp **Windows Lock Screen & Logon Screen** bằng webcam 2D thông thường, kết hợp **Windows Credential Provider V2 (C++ COM DLL)** với **Engine nhận diện & chống giả mạo AI đa lớp bằng Python**.

---

## Tính năng nổi bật

### 1. Tích hợp trực tiếp Windows Lock Screen (`C++ COM DLL`)
- Hiển thị tùy chọn **Face Unlock (2D Webcam)** kèm **icon nhận diện khuôn mặt** ngay trong **Sign-in options** trên cả màn hình đăng nhập sau khi khởi động lại (`CPUS_LOGON`) lẫn màn hình khóa `Win + L` (`CPUS_UNLOCK_WORKSTATION`).
- Chạy song song và **không bao giờ vô hiệu hóa** Password / PIN mặc định của Windows.
- Hiển thị **hướng dẫn thử thách người thật theo thời gian thực** (Streaming `PROGRESS` qua Named Pipe) ngay trên màn hình khóa.
- Dịch vụ nền tự khởi động cùng Windows dưới quyền `SYSTEM` (`AtStartup`), hoạt động ngay cả sau khi **restart máy** mà không cần mở ứng dụng GUI.

### 2. Chống giả mạo đa lớp (Anti-Spoofing & Active Liveness)
Ngăn chặn việc dùng ảnh chụp trên điện thoại, ảnh in 2D hoặc video quay sẵn:
- **Lớp 1 — AI Face Anti-Spoofing (`MiniFASNetV2 + MiniFASNetV1SE` Ensemble)**: Chấm điểm *Người thật vs Ảnh/Màn hình* trên từng khung hình qua OpenCV DNN. Phát hiện ảnh/màn hình sẽ **hủy quét ngay lập tức** (~0.35 giây).
- **Lớp 2 — Kiểm tra vật lý & Optical Flow (`OpticalFlowAntiSpoof`)**: Chặn ảnh đen trắng/lóa màn hình và phân tách chuyển động vùng mặt với hậu cảnh (phát hiện chuyển động mặt phẳng cứng khi ai đó cầm điện thoại/ảnh di chuyển).
- **Lớp 3 — Thử thách người thật 2 bước (nhanh ~2–3s)**:
  1. Nhìn thẳng vào webcam và **nháy mắt 1 lần** (`EyeBlinkTracker` — biến dạng phi cứng mà ảnh tĩnh không thể làm được).
  2. **Quay nhẹ đầu sang TRÁI hoặc PHẢI (ngẫu nhiên)** để đo thị sai 3D giữa mũi và 2 mắt từ 5 landmarks của YuNet (chống video quay sẵn).

### 3. Bảo mật hệ thống (System Hardening) & Cảnh báo Email tức thì
- **Xác minh tiến trình `LogonUI.exe` + `SYSTEM`**: Lệnh `SCAN` (lấy thông tin đăng nhập) trên Named Pipe `\\.\pipe\WinFaceUnlockPipe` chỉ chấp nhận kết nối đồng thời có SID `NT AUTHORITY\SYSTEM` (`S-1-5-18`) và đường dẫn thực thi chính xác `C:\Windows\System32\LogonUI.exe`.
- **Mã hóa DPAPI gắn cứng máy (`MachineGuid`) + Khóa ACL**: Mật khẩu Windows (`credentials.dat`) và Gmail App Password (`email_secret.dat`) được mã hóa bằng Windows DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`) kết hợp `MachineGuid`, khóa quyền chỉ cho `SYSTEM` và `Administrators`.
- **Chống tráo dữ liệu khuôn mặt (`HMAC-SHA256`)**: File `faces.npz` được ký toàn vẹn (`faces.npz.sig` + `integrity.key`). Nếu bị sửa/tráo trái phép, hệ thống tự từ chối mở khóa và gửi cảnh báo.
- **Lưu ảnh bằng chứng & Gửi Email cảnh báo ngay lập tức**: Mỗi khi phát hiện giả mạo (không cần đợi đủ số lần khóa), hệ thống tự chụp ảnh lưu vào `C:\ProgramData\WinFaceUnlock\intruder_logs\` và gửi Email đính kèm ảnh chụp ngay trên luồng nền.
- **Chống Brute-Force**: Tự động tạm khóa Face Unlock 60 giây sau **5 lần** thử sai / giả mạo liên tiếp (có thể tùy chỉnh).
- **Tự động khóa khi rời bàn (`Presence Guard`)**: Tùy chọn tự khóa Windows (`LockWorkStation`) khi bạn rời khỏi webcam quá N giây (tự động bỏ qua khi webcam đang dùng cho Zoom/Meet/Teams hoặc khi máy đã khóa).

---

## Cấu trúc dự án

```text
WinFaceUnlock/
├── credential_provider/          # C++ Windows Credential Provider V2 (x64 COM DLL)
│   ├── guid.h, dll.cpp           # CLSID, COM ClassFactory & exports
│   ├── provider.h / provider.cpp # ICredentialProvider + ICredentialProviderSetUserArray
│   ├── credential.h / .cpp       # ICredentialProviderCredential2 + Streaming Pipe Client
│   ├── face_icon_data.h          # Icon khuôn mặt 64x64 32-bit BGRA nhúng trực tiếp
│   └── build.bat                 # Biên dịch x64 DLL với MSVC (/MT, /utf-8)
├── python/
│   ├── config.py                 # Đường dẫn & cấu hình mặc định
│   ├── cred_store.py             # DPAPI Machine-Bound & HMAC-SHA256 integrity
│   ├── liveness.py               # MiniFASNetV2/V1SE, EyeBlinkTracker, 3D Parallax, Optical Flow
│   ├── face_engine.py            # OpenCV YuNet + SFace + lõi Anti-Spoofing
│   ├── face_service.py           # Named Pipe Service (SYSTEM-only, LogonUI verify, Audit)
│   ├── email_alert.py            # Gửi Email SMTP (STARTTLS/SSL, AUTH PLAIN, đính kèm ảnh)
│   ├── presence_guard.py         # Tự động khóa máy khi rời khỏi bàn (User Session)
│   ├── app_gui.py                # Ứng dụng quản lý GUI (3 tab)
│   └── test_client.py            # Công cụ test kết nối Named Pipe
├── scripts/
│   ├── install_provider.ps1      # Cài DLL vào System32, Registry, Scheduled Tasks & ACL (Admin)
│   └── uninstall_provider.ps1    # Gỡ bỏ hoàn toàn & sạch sẽ (Admin)
├── models/                       # Các file ONNX (tự động tải khi chạy lần đầu)
├── start_gui.bat                 # Mở ứng dụng quản lý (tự động xin quyền Admin UAC)
└── start_service_console.bat     # Chạy thử service ở chế độ console để debug
```

---

## Yêu cầu hệ thống
- **Windows 10 / 11 (64-bit)** với webcam 2D thông thường.
- **Python 3.10+** (dự án dùng môi trường ảo `.venv` với `opencv-contrib-python`, `numpy`, `pillow`).
- **Visual Studio 2022** (Build Tools / Community có C++ Desktop) nếu muốn tự biên dịch lại `WinFaceCredentialProvider.dll`.

---

## Hướng dẫn cài đặt & sử dụng

### 1. Cài môi trường Python (nếu clone mới từ GitHub)
```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
```
*(Các mô hình ONNX: `YuNet`, `SFace`, `MiniFASNetV2`, `MiniFASNetV1SE` sẽ được tự động tải vào thư mục `models/` ở lần chạy đầu tiên.)*

### 2. Biên dịch DLL (nếu chưa có file `.dll`)
Chạy `credential_provider\build.bat` để tạo `credential_provider\WinFaceCredentialProvider.dll`.

### 3. Đăng ký khuôn mặt & Cấu hình
1. Chạy **`start_gui.bat`** (bấm **Yes** khi UAC yêu cầu quyền Administrator).
2. Bấm **Bật Webcam** → nhìn thẳng vào camera → bấm **Chụp nhanh 5 mẫu** (nên nghiêng nhẹ vài góc tự nhiên).
   - Bạn có thể giơ thử ảnh trên điện thoại trước webcam để thấy AI báo đỏ `SPOOF / GIA MAO`.
3. Ở tab **Bảo mật & Lock Screen**:
   - Nhập **Username** và **Mật khẩu Windows thực** (*không phải mã PIN*) → bấm **Lưu tài khoản**.
   - Chọn **Mức bảo mật** (khuyên dùng: **Cao — AI + Nháy mắt + Quay đầu 3D**) → bấm **Lưu cài đặt**.
4. *(Tùy chọn)* Ở tab **Nâng cao & Auto-Lock**:
   - Bật/tắt **Optical Flow**, **Xác minh `LogonUI.exe`**, chỉnh số lần thử sai (mặc định `5`), hoặc bật **Tự động khóa máy khi rời khỏi bàn**.
5. *(Tùy chọn)* Ở tab **Cảnh báo Email**:
   - Bật gửi Email cảnh báo, điền **Email gửi**, **Email nhận**, và **Gmail App Password (16 ký tự)** của đúng tài khoản Email gửi → bấm **Lưu cấu hình Email** → bấm **Gửi Email thử nghiệm**.
   - *Lưu ý*: Kiểm tra mục **Spam** lần đầu và chọn *"Không phải thư rác"* để điện thoại nhận thông báo đẩy ngay lập tức.

### 4. Tích hợp vào Windows Lock Screen
1. Bấm **Cài Credential Provider (Admin)** trong ứng dụng (hoặc chạy `scripts\install_provider.ps1` bằng quyền Administrator).
2. Khi góc trên phải báo **`Service: Đang chạy (Online)`**, bấm **Kiểm thử quét qua Background Service (TEST_SCAN)** để thử quy trình 2 bước (nháy mắt → quay đầu).
3. Nhấn **`Win + L`** → chọn **Sign-in options** → bấm vào **icon khuôn mặt** để mở khóa!

---

## Gỡ bỏ & Khôi phục an toàn
- Password / PIN mặc định của Windows luôn hoạt động song song làm phương án dự phòng.
- Để gỡ bỏ hoàn toàn: bấm **Gỡ bỏ (Admin)** trong ứng dụng hoặc chạy `scripts\uninstall_provider.ps1` với quyền Administrator.
- Nhật ký hệ thống và ảnh bằng chứng được lưu tại `C:\ProgramData\WinFaceUnlock\`:
  - `service.log` — Nhật ký hoạt động service & gửi Email.
  - `security_audit.log` — Nhật ký sự kiện bảo mật (giả mạo, truy cập trái phép, khóa tạm thời).
  - `intruder_logs\` — Ảnh chụp các lần phát hiện giả mạo / mở khóa thất bại.

> **Lưu ý giới hạn phần cứng**: Dù đã tích hợp AI Anti-Spoofing (`MiniFASNet`), Eye-Blink, 3D Parallax và Optical Flow để chặn ảnh in, màn hình điện thoại và video quay sẵn, webcam 2D thường không có cảm biến hồng ngoại (IR) hay đo chiều sâu 3D chuyên dụng nên vẫn cần ánh sáng đủ rõ để nhận diện chính xác.
