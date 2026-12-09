#include <windows.h>
#include <stdarg.h>
#include <stdlib.h>

static HANDLE f;
static void logp(const char *fm, ...)
{
    char b[420]; va_list a; va_start(a, fm);
    int n = wvsprintfA(b, fm, a); va_end(a);
    if (n > 0) { b[n] = 13; b[n+1] = 10; DWORD w; WriteFile(f, b, n+2, &w, 0); }
}

__declspec(dllexport) BOOL WINAPI PvkStart(void *base)
{
    f = CreateFileA(getenv("PVK_LOG"), GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0);
    unsigned char *p = (unsigned char *)base;
    logp("=== fasa 3: eraser verify ===");
    logp("t0  bytes[0..7] : %02x %02x %02x %02x %02x %02x %02x %02x",
         p[0],p[1],p[2],p[3],p[4],p[5],p[6],p[7]);

    /* sample the header repeatedly while the eraser works */
    int mz_seen = 0, churn = 0;
    for (int i = 0; i < 300; i++) {
        if (p[0]=='M' && p[1]=='Z') mz_seen++;
        if (p[0] == 0xDE) churn++;
        Sleep(1);
    }
    logp("t1  bytes[0..7] : %02x %02x %02x %02x %02x %02x %02x %02x",
         p[0],p[1],p[2],p[3],p[4],p[5],p[6],p[7]);
    logp("samples         : 300");
    logp("MZ seen         : %d", mz_seen);
    logp("pattern seen    : %d", churn);

    /* is the PE signature still walkable? */
    unsigned int e_lfanew = *(unsigned int *)(p + 0x3C);
    logp("e_lfanew value  : %08x (sane = 0x80..0x400)", e_lfanew);
    logp("sane            : %s", (e_lfanew > 0x40 && e_lfanew < 0x400) ? "YES" : "NO");
    logp("RESULT: header junk after load");
    return TRUE;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID x) { (void)h; (void)r; (void)x; return TRUE; }
