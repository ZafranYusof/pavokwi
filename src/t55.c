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
    unsigned char *b0 = (unsigned char *)base;
    HMODULE gm = GetModuleHandleA("pvk.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef void *(__stdcall *pDir)(void *, int, int, unsigned long *);
    pDir rdir = (pDir)GetProcAddress(nt, "RtlImageDirectoryEntryToData");
    unsigned long sz = 0;
    void *d0 = rdir ? rdir(b0, 1, 0, &sz) : 0;
    wsprintfA(q, "h: rdir=%p sz=%x\r\n", d0, sz); lg(q);
    typedef long (__stdcall *pGPA)(void *, void *, unsigned short, void **);
    pGPA gpa = (pGPA)GetProcAddress(nt, "LdrGetProcedureAddress");
    static char nm[] = "PvkStart";
    struct { unsigned short L, M; char *B; } as = { 8, 9, nm };
    void *addr = 0;
    long st = gpa ? gpa(gm, &as, 0, &addr) : -999;
    wsprintfA(q, "h: LdrGPA st=%08x addr=%p\r\n", (unsigned)st, addr); lg(q);
    addr = 0; st = gpa ? gpa(gm, 0, 0, &addr) : -999;
    wsprintfA(q, "h: LdrGPA ord0 st=%08x addr=%p\r\n", (unsigned)st, addr); lg(q);
    return TRUE;
}
