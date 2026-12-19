#include <winsock2.h>
#include <windows.h>
static void lg(const char *s)
{
    HANDLE f = CreateFileA("C:\\tmp\\pavokwi\\rev2.txt", FILE_APPEND_DATA, FILE_SHARE_READ, 0, OPEN_ALWAYS, 0, 0);
    if (f != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(f, s, lstrlenA(s), &w, 0); CloseHandle(f); }
}
__declspec(dllexport) BOOL WINAPI PvkStart(void *base, void *er)
{
    (void)base; (void)er;
    lg("h: masuk\r\n");
    char q[300];
    HMODULE gm = GetModuleHandleA("pvk.dll");
    wsprintfA(q, "h: GetModuleHandle(pvk.dll)=%p base=%p\r\n", (void*)gm, (void*)base); lg(q);
    HMODULE gm2 = GetModuleHandleA("PVK.DLL");
    wsprintfA(q, "h: GetModuleHandle(PVK.DLL)=%p\r\n", (void*)gm2); lg(q);
    return TRUE;
}
