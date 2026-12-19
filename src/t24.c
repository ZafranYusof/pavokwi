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
    char q[240];
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef long (__stdcall *pHash)(void *, unsigned char, unsigned long, unsigned long *);
    pHash hf = (pHash)GetProcAddress(nt, "RtlHashUnicodeString");
    static WCHAR k[] = L"KERNEL32.DLL";
    struct { USHORT L, M; WCHAR *B; } u = { 24, 26, k };
    unsigned long h1 = 0, h2 = 0, h3 = 0;
    hf(&u, 1, 0, &h1);
    hf(&u, 1, 1, &h2);
    hf(&u, 0, 0, &h3);
    wsprintfA(q, "h: k32 hash: case=%08x x65599=%08x nocase=%08x\r\n",
              (unsigned)h1, (unsigned)h2, (unsigned)h3);
    lg(q);
    return TRUE;
}
