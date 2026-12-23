// Bastion Endpoint Security - management console entry point.
#include "../common/winutil.h"

#include <objbase.h>

#include "app.h"

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR commandLine, int show) {
    const bool afterUpdate = wcsstr(commandLine, L"--after-update") != nullptr;
    // One console per session is enough. After an update, the previous version
    // started this one and is closing: wait for it.
    HANDLE mutex = CreateMutexW(nullptr, TRUE, L"Local\\BastionConsoleSingleInstance");
    bool exists = mutex && GetLastError() == ERROR_ALREADY_EXISTS;
    if (exists && afterUpdate) {
        DWORD wait = WaitForSingleObject(mutex, 15000);
        exists = wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED;
    }
    if (exists) {
        if (HWND existing = FindWindowW(L"BastionConsoleWindow", nullptr)) {
            ShowWindow(existing, SW_RESTORE);
            SetForegroundWindow(existing);
        }
        return 0;
    }
    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    int rc;
    {
        bastion::console::App app;
        if (afterUpdate) app.SetAfterUpdate();
        rc = app.Run(instance, show);
    }
    if (SUCCEEDED(hr)) CoUninitialize();
    if (mutex) CloseHandle(mutex);
    return rc;
}
