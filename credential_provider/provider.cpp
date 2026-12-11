#include <windows.h>
#include <shlwapi.h>
#include <string>

#include "guid.h"
#include "provider.h"
#include "credential.h"

static const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR s_rgFieldDescriptors[FID_NUM_FIELDS] = {
    { FID_TILE_IMAGE, CPFT_TILE_IMAGE,    const_cast<LPWSTR>(L"Face Unlock"),             GUID_NULL },
    { FID_TITLE,      CPFT_LARGE_TEXT,    const_cast<LPWSTR>(L"Face Unlock (2D Webcam)"), GUID_NULL },
    { FID_STATUS,     CPFT_SMALL_TEXT,    const_cast<LPWSTR>(L"Trạng thái"),              GUID_NULL },
    { FID_SUBMIT,     CPFT_SUBMIT_BUTTON, const_cast<LPWSTR>(L"Quét khuôn mặt"),          GUID_NULL },
};

CWinFaceProvider::CWinFaceProvider()
    : m_cRef(1),
      m_cpus(CPUS_INVALID),
      m_pProviderEvents(nullptr),
      m_upAdviseContext(0),
      m_pUserArray(nullptr) {
    DllAddRef();
}

CWinFaceProvider::~CWinFaceProvider() {
    ClearCredentials();
    if (m_pProviderEvents) {
        m_pProviderEvents->Release();
        m_pProviderEvents = nullptr;
    }
    if (m_pUserArray) {
        m_pUserArray->Release();
        m_pUserArray = nullptr;
    }
    DllRelease();
}

void CWinFaceProvider::ClearCredentials() {
    for (auto* cred : m_credentials) {
        if (cred) cred->Release();
    }
    m_credentials.clear();
}

void CWinFaceProvider::BuildCredentials() {
    ClearCredentials();

    if (m_pUserArray) {
        DWORD count = 0;
        if (SUCCEEDED(m_pUserArray->GetCount(&count)) && count > 0) {
            for (DWORD i = 0; i < count; ++i) {
                ICredentialProviderUser* pUser = nullptr;
                if (SUCCEEDED(m_pUserArray->GetAt(i, &pUser)) && pUser) {
                    LPWSTR pwszSid = nullptr;
                    if (SUCCEEDED(pUser->GetSid(&pwszSid)) && pwszSid) {
                        auto* cred = new (std::nothrow) CWinFaceCredential();
                        if (cred) {
                            cred->Initialize(m_cpus, pwszSid, this);
                            m_credentials.push_back(cred);
                        }
                        CoTaskMemFree(pwszSid);
                    }
                    pUser->Release();
                }
            }
        }
    }

    // Fallback: create one generic tile if no users were enumerated
    if (m_credentials.empty()) {
        auto* cred = new (std::nothrow) CWinFaceCredential();
        if (cred) {
            cred->Initialize(m_cpus, L"", this);
            m_credentials.push_back(cred);
        }
    }
}

ULONG CWinFaceProvider::AddRef() {
    return InterlockedIncrement(&m_cRef);
}

ULONG CWinFaceProvider::Release() {
    LONG cRef = InterlockedDecrement(&m_cRef);
    if (cRef == 0) {
        delete this;
    }
    return cRef;
}

HRESULT CWinFaceProvider::QueryInterface(REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (riid == IID_IUnknown || riid == IID_ICredentialProvider) {
        *ppv = static_cast<ICredentialProvider*>(this);
        AddRef();
        return S_OK;
    }
    if (riid == IID_ICredentialProviderSetUserArray) {
        *ppv = static_cast<ICredentialProviderSetUserArray*>(this);
        AddRef();
        return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
}

HRESULT CWinFaceProvider::SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD) {
    if (cpus == CPUS_LOGON || cpus == CPUS_UNLOCK_WORKSTATION) {
        m_cpus = cpus;
        return S_OK;
    }
    return E_NOTIMPL;
}

HRESULT CWinFaceProvider::SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) {
    return E_NOTIMPL;
}

HRESULT CWinFaceProvider::Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) {
    if (m_pProviderEvents) {
        m_pProviderEvents->Release();
        m_pProviderEvents = nullptr;
    }
    m_pProviderEvents = pcpe;
    if (m_pProviderEvents) {
        m_pProviderEvents->AddRef();
    }
    m_upAdviseContext = upAdviseContext;
    return S_OK;
}

HRESULT CWinFaceProvider::UnAdvise() {
    if (m_pProviderEvents) {
        m_pProviderEvents->Release();
        m_pProviderEvents = nullptr;
    }
    m_upAdviseContext = 0;
    return S_OK;
}

HRESULT CWinFaceProvider::GetFieldDescriptorCount(DWORD* pdwCount) {
    if (!pdwCount) return E_POINTER;
    *pdwCount = FID_NUM_FIELDS;
    return S_OK;
}

HRESULT CWinFaceProvider::GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) {
    if (!ppcpfd) return E_POINTER;
    if (dwIndex >= FID_NUM_FIELDS) return E_INVALIDARG;

    auto* pDesc = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(
        CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
    if (!pDesc) return E_OUTOFMEMORY;

    pDesc->dwFieldID = s_rgFieldDescriptors[dwIndex].dwFieldID;
    pDesc->cpft = s_rgFieldDescriptors[dwIndex].cpft;
    pDesc->guidFieldType = s_rgFieldDescriptors[dwIndex].guidFieldType;
    HRESULT hr = SHStrDupW(s_rgFieldDescriptors[dwIndex].pszLabel, &pDesc->pszLabel);
    if (FAILED(hr)) {
        CoTaskMemFree(pDesc);
        return hr;
    }
    *ppcpfd = pDesc;
    return S_OK;
}

HRESULT CWinFaceProvider::SetUserArray(ICredentialProviderUserArray* users) {
    if (m_pUserArray) {
        m_pUserArray->Release();
        m_pUserArray = nullptr;
    }
    m_pUserArray = users;
    if (m_pUserArray) {
        m_pUserArray->AddRef();
    }
    BuildCredentials();
    return S_OK;
}

HRESULT CWinFaceProvider::GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) {
    if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault) return E_POINTER;

    if (m_credentials.empty()) {
        BuildCredentials();
    }

    *pdwCount = static_cast<DWORD>(m_credentials.size());
    *pdwDefault = CREDENTIAL_PROVIDER_NO_DEFAULT;
    *pbAutoLogonWithDefault = FALSE;

    for (DWORD i = 0; i < m_credentials.size(); ++i) {
        if (m_credentials[i]->IsAuthenticated()) {
            *pdwDefault = i;
            *pbAutoLogonWithDefault = TRUE;
            break;
        }
    }
    return S_OK;
}

HRESULT CWinFaceProvider::GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) {
    if (!ppcpc) return E_POINTER;
    if (dwIndex >= m_credentials.size()) return E_INVALIDARG;
    return m_credentials[dwIndex]->QueryInterface(IID_ICredentialProviderCredential, reinterpret_cast<void**>(ppcpc));
}

void CWinFaceProvider::NotifyCredentialsChanged() {
    if (m_pProviderEvents) {
        m_pProviderEvents->CredentialsChanged(m_upAdviseContext);
    }
}
