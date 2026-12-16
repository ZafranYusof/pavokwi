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
    char q[260];
    typedef long (__stdcall *pLGD)(void *, void *, void *, void **);
    pLGD fg = (pLGD)GetProcAddress(nt, "LdrGetDllHandle");
    static WCHAR k32[] = L"kernel32.dll";
    struct { USHORT L, M; WCHAR *B; } uk = { 24, 26, k32 };
    void *o1 = 0;
    long s1 = fg ? fg(0, 0, &uk, &o1) : -999;
    wsprintfA(q, "h: k32 st=%08x out=%p (gmh=%p)\r\n", (unsigned)s1, o1,
              (void*)GetModuleHandleA("kernel32.dll"));
    lg(q);
    static WCHAR mine[] = L"pvk.dll";
    struct { USHORT L, M; WCHAR *B; } um = { 14, 16, mine };
    void *o2 = 0;
    long s2 = fg ? fg(0, 0, &um, &o2) : -999;
    wsprintfA(q, "h: pvk st=%08x out=%p\r\n", (unsigned)s2, o2);
    lg(q);
    return TRUE;
}
