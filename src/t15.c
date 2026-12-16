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
    typedef long (__stdcall *pHash)(void *, unsigned char, unsigned long, unsigned long *);
    pHash hf = (pHash)GetProcAddress(nt, "RtlHashUnicodeString");
    static WCHAR nm[] = L"PVK.DLL";
    struct { USHORT L, M; WCHAR *B; } us = { 14, 16, nm };
    unsigned long h0 = 0, h1 = 0, h2 = 0;
    long s0 = hf(&us, 1, 0, &h0);
    long s1 = hf(&us, 1, 1, &h1);
    long s2 = hf(&us, 0, 0, &h2);
    char q[240];
    wsprintfA(q, "h: alg0 s=%d h=%08x | alg1 s=%d h=%08x | nocase=%08x\r\n",
              (int)s0, (unsigned)h0, (int)s1, (unsigned)h1, (unsigned)h2);
    lg(q);
    return TRUE;
}
