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
    /* ask the loader API directly; it returns a status instead of lying */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef long (__stdcall *pLGD)(void *, void *, void *, void *);
    pLGD f = (pLGD)GetProcAddress(nt, "LdrGetDllHandle");
    static WCHAR nm[] = L"pvk.dll";
    struct { USHORT L, M; WCHAR *B; } us = { 14, 16, nm };
    HMODULE out2 = 0;
    long st = f ? f(0, 0, &us, &out2) : -999;
    char q[160];
    wsprintfA(q, "h: LdrGetDllHandle st=%08x out=%p\r\n", (unsigned)st, (void*)out2);
    lg(q);
    /* now the real GetModuleHandle, case variations */
    HMODULE g1 = GetModuleHandleA("pvk.dll");
    HMODULE g2 = GetModuleHandleA("PVK.DLL");
    wsprintfA(q, "h: gmh lower=%p upper=%p\r\n", (void*)g1, (void*)g2);
    lg(q);
    return TRUE;
}
