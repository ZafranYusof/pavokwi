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
    HMODULE k = GetModuleHandleA("kernel32.dll");
    HMODULE s = GetModuleHandleA("peb95.dll");
    HMODULE m = GetModuleHandleA("pvk.dll");
    HMODULE t = GetModuleHandleA("t7.dll");
    if (k) lg("h: k32 OK\r\n"); else lg("h: k32 GAGAL\r\n");
    if (s) lg("h: peb95 OK\r\n"); else lg("h: peb95 GAGAL\r\n");
    if (m) lg("h: pvk OK\r\n"); else lg("h: pvk GAGAL\r\n");
    if (t) lg("h: t7 OK\r\n"); else lg("h: t7 GAGAL\r\n");
    return TRUE;
}
