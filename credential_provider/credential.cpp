#define SECURITY_WIN32
#include <windows.h>
#include <ntsecapi.h>
#include <wincred.h>
#include <shlwapi.h>
#include <strsafe.h>
#include <vector>
#include <string>

#include "guid.h"
#include "credential.h"
#include "provider.h"
#include "face_icon_data.h"

static std::wstring Utf8ToWide(const std::string& str) {
    if (str.empty()) return L"";
    int len = MultiByteToWideChar(CP_UTF8, 0, str.data(), (int)str.size(), nullptr, 0);
    if (len <= 0) return L"";
    std::wstring out(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, str.data(), (int)str.size(), &out[0], len);
    return out;
}

static std::vector<std::string> SplitTab(const std::string& s) {
    std::vector<std::string> parts;
    size_t start = 0;
    while (true) {
        size_t pos = s.find('\t', start);
        if (pos == std::string::npos) {
            parts.push_back(s.substr(start));
            break;
        }
        parts.push_back(s.substr(start, pos - start));
        start = pos + 1;
    }
    return parts;
}

static HRESULT RetrieveNegotiateAuthPackage(ULONG* pulAuthPackage) {
    HANDLE hLsa = nullptr;
    NTSTATUS status = LsaConnectUntrusted(&hLsa);
    if (status != 0) {
        return HRESULT_FROM_NT(status);
    }

    const char* pkgName = "Negotiate";
    LSA_STRING name;
    name.Buffer = const_cast<PCHAR>(pkgName);
    name.Length = (USHORT)strlen(pkgName);
    name.MaximumLength = name.Length;

    ULONG authPkg = 0;
    status = LsaLookupAuthenticationPackage(hLsa, &name, &authPkg);
    LsaDeregisterLogonProcess(hLsa);

    if (status != 0) {
        return HRESULT_FROM_NT(status);
    }
    *pulAuthPackage = authPkg;
    return S_OK;
}

CWinFaceCredential::CWinFaceCredential()
    : m_cRef(1),
      m_cpus(CPUS_INVALID),
      m_pProvider(nullptr),
      m_pCredEvents(nullptr),
      m_statusText(L"Nhấn mũi tên để quét khuôn mặt 2D qua webcam"),
      m_authenticated(false),
      m_scanning(false) {
    InitializeCriticalSection(&m_cs);
    DllAddRef();
}

CWinFaceCredential::~CWinFaceCredential() {
    ClearSecret();
    if (m_pCredEvents) {
        m_pCredEvents->Release();
        m_pCredEvents = nullptr;
    }
    DeleteCriticalSection(&m_cs);
    DllRelease();
}

void CWinFaceCredential::ClearSecret() {
    EnterCriticalSection(&m_cs);
    if (!m_password.empty()) {
        SecureZeroMemory(&m_password[0], m_password.size() * sizeof(wchar_t));
        m_password.clear();
    }
    m_domain.clear();
    m_username.clear();
    m_authenticated = false;
    LeaveCriticalSection(&m_cs);
}

HRESULT CWinFaceCredential::Initialize(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
                                       const std::wstring& userSid,
                                       CWinFaceProvider* pProvider) {
    m_cpus = cpus;
    m_userSid = userSid;
    m_pProvider = pProvider;
    return S_OK;
}

bool CWinFaceCredential::IsAuthenticated() const {
    return m_authenticated;
}

ULONG CWinFaceCredential::AddRef() {
    return InterlockedIncrement(&m_cRef);
}

ULONG CWinFaceCredential::Release() {
    LONG cRef = InterlockedDecrement(&m_cRef);
    if (cRef == 0) {
        delete this;
    }
    return cRef;
}

HRESULT CWinFaceCredential::QueryInterface(REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (riid == IID_IUnknown ||
        riid == IID_ICredentialProviderCredential ||
        riid == IID_ICredentialProviderCredential2) {
        *ppv = static_cast<ICredentialProviderCredential2*>(this);
        AddRef();
        return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
}

HRESULT CWinFaceCredential::Advise(ICredentialProviderCredentialEvents* pcpce) {
    EnterCriticalSection(&m_cs);
    if (m_pCredEvents) {
        m_pCredEvents->Release();
        m_pCredEvents = nullptr;
    }
    if (pcpce) {
        m_pCredEvents = pcpce;
        m_pCredEvents->AddRef();
    }
    LeaveCriticalSection(&m_cs);
    return S_OK;
}

HRESULT CWinFaceCredential::UnAdvise() {
    EnterCriticalSection(&m_cs);
    if (m_pCredEvents) {
        m_pCredEvents->Release();
        m_pCredEvents = nullptr;
    }
    LeaveCriticalSection(&m_cs);
    return S_OK;
}

HRESULT CWinFaceCredential::SetSelected(BOOL* pbAutoLogon) {
    if (!pbAutoLogon) return E_POINTER;
    EnterCriticalSection(&m_cs);
    bool authed = m_authenticated;
    bool scanning = m_scanning;
    LeaveCriticalSection(&m_cs);

    if (authed) {
        *pbAutoLogon = TRUE;
        return S_OK;
    }

    *pbAutoLogon = FALSE;
    if (!scanning) {
        StartFaceScanAsync();
    }
    return S_OK;
}

HRESULT CWinFaceCredential::SetDeselected() {
    return S_OK;
}

HRESULT CWinFaceCredential::GetFieldState(DWORD dwFieldID,
                                          CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
                                          CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) {
    if (!pcpfs || !pcpfis) return E_POINTER;
    switch (dwFieldID) {
        case FID_TILE_IMAGE:
            *pcpfs = CPFS_DISPLAY_IN_BOTH;
            *pcpfis = CPFIS_NONE;
            return S_OK;
        case FID_TITLE:
            *pcpfs = CPFS_DISPLAY_IN_BOTH;
            *pcpfis = CPFIS_NONE;
            return S_OK;
        case FID_STATUS:
            *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
            *pcpfis = CPFIS_NONE;
            return S_OK;
        case FID_SUBMIT:
            *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
            *pcpfis = CPFIS_NONE;
            return S_OK;
        default:
            return E_INVALIDARG;
    }
}

HRESULT CWinFaceCredential::GetStringValue(DWORD dwFieldID, LPWSTR* ppwsz) {
    if (!ppwsz) return E_POINTER;
    *ppwsz = nullptr;
    switch (dwFieldID) {
        case FID_TITLE:
            return SHStrDupW(L"Face Unlock (2D Webcam)", ppwsz);
        case FID_STATUS: {
            EnterCriticalSection(&m_cs);
            std::wstring txt = m_statusText;
            LeaveCriticalSection(&m_cs);
            return SHStrDupW(txt.c_str(), ppwsz);
        }
        case FID_SUBMIT:
            return SHStrDupW(L"Quét khuôn mặt", ppwsz);
        default:
            return E_INVALIDARG;
    }
}

HRESULT CWinFaceCredential::GetBitmapValue(DWORD dwFieldID, HBITMAP* phbmp) {
    if (!phbmp) return E_POINTER;
    *phbmp = nullptr;
    if (dwFieldID != FID_TILE_IMAGE) {
        return E_INVALIDARG;
    }

    BITMAPINFO bmi = {};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = FACE_ICON_W;
    bmi.bmiHeader.biHeight = -FACE_ICON_H; // top-down DIB
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void* pvBits = nullptr;
    HBITMAP hbmp = CreateDIBSection(nullptr, &bmi, DIB_RGB_COLORS, &pvBits, nullptr, 0);
    if (!hbmp || !pvBits) {
        return E_OUTOFMEMORY;
    }

    memcpy(pvBits, g_faceIconBGRA, sizeof(g_faceIconBGRA));
    *phbmp = hbmp;
    return S_OK;
}

HRESULT CWinFaceCredential::GetCheckboxValue(DWORD, BOOL*, LPWSTR*) {
    return E_NOTIMPL;
}

HRESULT CWinFaceCredential::GetSubmitButtonValue(DWORD dwFieldID, DWORD* pdwAdjacentTo) {
    if (!pdwAdjacentTo) return E_POINTER;
    if (dwFieldID == FID_SUBMIT) {
        *pdwAdjacentTo = FID_STATUS;
        return S_OK;
    }
    return E_INVALIDARG;
}

HRESULT CWinFaceCredential::GetComboBoxValueCount(DWORD, DWORD*, DWORD*) {
    return E_NOTIMPL;
}

HRESULT CWinFaceCredential::GetComboBoxValueAt(DWORD, DWORD, LPWSTR*) {
    return E_NOTIMPL;
}

HRESULT CWinFaceCredential::SetStringValue(DWORD, LPCWSTR) {
    return E_NOTIMPL;
}

HRESULT CWinFaceCredential::SetCheckboxValue(DWORD, BOOL) {
    return E_NOTIMPL;
}

HRESULT CWinFaceCredential::SetComboBoxSelectedValue(DWORD, DWORD) {
    return E_NOTIMPL;
}

HRESULT CWinFaceCredential::CommandLinkClicked(DWORD) {
    return E_NOTIMPL;
}

HRESULT CWinFaceCredential::GetUserSid(LPWSTR* ppszSid) {
    if (!ppszSid) return E_POINTER;
    if (m_userSid.empty()) {
        *ppszSid = nullptr;
        return S_FALSE;
    }
    return SHStrDupW(m_userSid.c_str(), ppszSid);
}

void CWinFaceCredential::UpdateStatusText(const std::wstring& text) {
    ICredentialProviderCredentialEvents* pEvents = nullptr;
    EnterCriticalSection(&m_cs);
    m_statusText = text;
    if (m_pCredEvents) {
        pEvents = m_pCredEvents;
        pEvents->AddRef();
    }
    LeaveCriticalSection(&m_cs);

    if (pEvents) {
        pEvents->SetFieldString(this, FID_STATUS, text.c_str());
        pEvents->Release();
    }
}

void CWinFaceCredential::StartFaceScanAsync() {
    EnterCriticalSection(&m_cs);
    if (m_scanning) {
        LeaveCriticalSection(&m_cs);
        return;
    }
    m_scanning = true;
    LeaveCriticalSection(&m_cs);

    AddRef(); // Keep object alive for worker thread
    HANDLE hThread = CreateThread(nullptr, 0, ScanThreadProc, this, 0, nullptr);
    if (hThread) {
        CloseHandle(hThread);
    } else {
        EnterCriticalSection(&m_cs);
        m_scanning = false;
        LeaveCriticalSection(&m_cs);
        Release();
    }
}

DWORD WINAPI CWinFaceCredential::ScanThreadProc(LPVOID lpParam) {
    CWinFaceCredential* self = static_cast<CWinFaceCredential*>(lpParam);
    self->RunScan();
    self->Release();
    return 0;
}

void CWinFaceCredential::RunScan() {
    UpdateStatusText(L"Đang quét khuôn mặt 2D qua webcam...");

    HANDLE hPipe = CreateFileW(
        WINFACE_PIPE_NAME,
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr);

    if (hPipe == INVALID_HANDLE_VALUE) {
        UpdateStatusText(L"Service nhận diện chưa chạy. Hãy dùng mật khẩu hoặc kiểm tra service.");
        EnterCriticalSection(&m_cs);
        m_scanning = false;
        LeaveCriticalSection(&m_cs);
        return;
    }

    const char* cmd = "SCAN\n";
    DWORD written = 0;
    BOOL okWrite = WriteFile(hPipe, cmd, (DWORD)strlen(cmd), &written, nullptr);

    std::string finalLine;
    if (okWrite) {
        std::string accum;
        char buf[4096];
        DWORD readBytes = 0;
        bool done = false;
        while (!done && ReadFile(hPipe, buf, sizeof(buf) - 1, &readBytes, nullptr) && readBytes > 0) {
            accum.append(buf, readBytes);
            size_t nlPos = 0;
            while ((nlPos = accum.find('\n')) != std::string::npos) {
                std::string line = accum.substr(0, nlPos);
                accum.erase(0, nlPos + 1);
                while (!line.empty() && line.back() == '\r') {
                    line.pop_back();
                }
                if (line.empty()) continue;

                const std::string progPrefix = "PROGRESS\t";
                if (line.rfind(progPrefix, 0) == 0) {
                    UpdateStatusText(Utf8ToWide(line.substr(progPrefix.size())));
                } else {
                    finalLine = std::move(line);
                    done = true;
                    break;
                }
            }
        }
        if (!accum.empty()) {
            SecureZeroMemory(&accum[0], accum.size());
        }
        SecureZeroMemory(buf, sizeof(buf));
    }
    CloseHandle(hPipe);

    auto parts = SplitTab(finalLine);
    if (parts.size() >= 4 && parts[0] == "MATCH") {
        EnterCriticalSection(&m_cs);
        m_domain = Utf8ToWide(parts[1]);
        m_username = Utf8ToWide(parts[2]);
        m_password = Utf8ToWide(parts[3]);
        m_authenticated = true;
        m_scanning = false;
        LeaveCriticalSection(&m_cs);

        // Wipe plaintext password from local copies
        if (!parts[3].empty()) {
            SecureZeroMemory(&parts[3][0], parts[3].size());
        }
        if (!finalLine.empty()) {
            SecureZeroMemory(&finalLine[0], finalLine.size());
        }

        UpdateStatusText(L"Đã xác thực người thật! Đang mở khóa...");
        if (m_pProvider) {
            m_pProvider->NotifyCredentialsChanged();
        }
    } else {
        std::wstring reason = L"Không khớp khuôn mặt. Nhấn mũi tên để quét lại.";
        if (parts.size() >= 2 && !parts[1].empty()) {
            reason = Utf8ToWide(parts[1]);
        }
        EnterCriticalSection(&m_cs);
        m_scanning = false;
        LeaveCriticalSection(&m_cs);
        UpdateStatusText(reason);
    }
}

HRESULT CWinFaceCredential::GetSerialization(
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
    LPWSTR* ppwszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) {

    if (!pcpgsr || !pcpcs) return E_POINTER;

    *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    ZeroMemory(pcpcs, sizeof(*pcpcs));
    if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

    EnterCriticalSection(&m_cs);
    bool authed = m_authenticated;
    std::wstring domain = m_domain;
    std::wstring username = m_username;
    std::wstring password = m_password;
    LeaveCriticalSection(&m_cs);

    if (!authed) {
        StartFaceScanAsync();
        if (ppwszOptionalStatusText) {
            SHStrDupW(L"Đang quét khuôn mặt 2D...", ppwszOptionalStatusText);
        }
        return S_OK;
    }

    ULONG authPackage = 0;
    HRESULT hr = RetrieveNegotiateAuthPackage(&authPackage);
    if (FAILED(hr)) {
        ClearSecret();
        if (ppwszOptionalStatusText) {
            SHStrDupW(L"Lỗi gói xác thực Windows Negotiate.", ppwszOptionalStatusText);
        }
        if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_ERROR;
        return hr;
    }

    std::wstring qualifiedUser;
    if (!domain.empty() && domain != L".") {
        qualifiedUser = domain + L"\\" + username;
    } else {
        wchar_t compName[MAX_COMPUTERNAME_LENGTH + 1] = {};
        DWORD compLen = MAX_COMPUTERNAME_LENGTH + 1;
        if (GetComputerNameW(compName, &compLen)) {
            qualifiedUser = std::wstring(compName) + L"\\" + username;
        } else {
            qualifiedUser = username;
        }
    }

    DWORD cbPacked = 0;
    CredPackAuthenticationBufferW(
        0,
        const_cast<LPWSTR>(qualifiedUser.c_str()),
        const_cast<LPWSTR>(password.c_str()),
        nullptr,
        &cbPacked);

    if (cbPacked == 0) {
        if (!password.empty()) {
            SecureZeroMemory(&password[0], password.size() * sizeof(wchar_t));
        }
        ClearSecret();
        return E_FAIL;
    }

    BYTE* pbPacked = static_cast<BYTE*>(CoTaskMemAlloc(cbPacked));
    if (!pbPacked) {
        if (!password.empty()) {
            SecureZeroMemory(&password[0], password.size() * sizeof(wchar_t));
        }
        ClearSecret();
        return E_OUTOFMEMORY;
    }

    BOOL packedOk = CredPackAuthenticationBufferW(
        0,
        const_cast<LPWSTR>(qualifiedUser.c_str()),
        const_cast<LPWSTR>(password.c_str()),
        pbPacked,
        &cbPacked);

    if (!password.empty()) {
        SecureZeroMemory(&password[0], password.size() * sizeof(wchar_t));
    }
    ClearSecret();

    if (!packedOk) {
        CoTaskMemFree(pbPacked);
        return HRESULT_FROM_WIN32(GetLastError());
    }

    pcpcs->ulAuthenticationPackage = authPackage;
    pcpcs->clsidCredentialProvider = CLSID_WinFaceCredentialProvider;
    pcpcs->rgbSerialization = pbPacked;
    pcpcs->cbSerialization = cbPacked;
    *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
    return S_OK;
}

HRESULT CWinFaceCredential::ReportResult(
    NTSTATUS ntsStatus,
    NTSTATUS,
    LPWSTR* ppwszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) {

    if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

    if (ntsStatus != 0) {
        if (ppwszOptionalStatusText) {
            SHStrDupW(L"Đăng nhập thất bại. Hãy kiểm tra lại mật khẩu đã lưu trong WinFaceUnlock.", ppwszOptionalStatusText);
        }
        if (pcpsiOptionalStatusIcon) {
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
        }
    }
    return S_OK;
}
