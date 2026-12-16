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
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    char q[240];
    /* LdrGetDllHandleByName(FullDllName, BaseDllName, &Handle) */
    typedef long (__stdcall *pByName)(void *, void *, void **);
    pByName fb = (pByName)GetProcAddress(nt, "LdrGetDllHandleByName");
    static WCHAR bn[] = L"pvk.dll";
    struct { USHORT L, M; WCHAR *B; } us = { 14, 16, bn };
    void *out = 0;
    long st = fb ? fb(0, &us, &out) : -999;
    wsprintfA(q, "h: ByName st=%08x out=%p\r\n", (unsigned)st, out);
    lg(q);
    /* LdrGetDllHandle with explicit path-ish flags */
    typedef long (__stdcall *pLGD)(void *, void *, void *, void **);
    pLGD fg = (pLGD)GetProcAddress(nt, "LdrGetDllHandle");
    void *out2 = 0;
    long st2 = fg ? fg(0, 0, &us, &out2) : -999;
    wsprintfA(q, "h: GetDllHandle st=%08x out=%p\r\n", (unsigned)st2, out2);
    lg(q);
    return TRUE;
}
