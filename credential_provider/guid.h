#pragma once
#include <windows.h>

// {7A3E9C12-4F5B-4D81-9E2A-6C8B1D4E2F90}
DEFINE_GUID(CLSID_WinFaceCredentialProvider,
    0x7a3e9c12, 0x4f5b, 0x4d81, 0x9e, 0x2a, 0x6c, 0x8b, 0x1d, 0x4e, 0x2f, 0x90);

static const wchar_t* const WINFACE_CLSID_STR = L"{7A3E9C12-4F5B-4D81-9E2A-6C8B1D4E2F90}";
static const wchar_t* const WINFACE_PIPE_NAME = L"\\\\.\\pipe\\WinFaceUnlockPipe";

enum FIELD_ID {
    FID_TILE_IMAGE = 0,
    FID_TITLE = 1,
    FID_STATUS = 2,
    FID_SUBMIT = 3,
    FID_NUM_FIELDS = 4
};

void DllAddRef();
void DllRelease();
