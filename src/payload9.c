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
static const char *pn(DWORD p)
{
    switch (p) {
    case PAGE_EXECUTE_READ: return "RX";
    case PAGE_EXECUTE_READWRITE: return "RWX";
    case PAGE_EXECUTE: return "X";
    case PAGE_READWRITE: return "RW";
    case PAGE_READONLY: return "R";
    case PAGE_NOACCESS: return "NO";
    default: return "?";
    }
}

__declspec(dllexport) BOOL WINAPI PvkStart(void *base)
{
    f = CreateFileA(getenv("PVK_LOG"), GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0);
    unsigned char *p = (unsigned char *)base;
    logp("=== fasa 5: protection verify ===");


    logp("step: about to query header");
    MEMORY_BASIC_INFORMATION hb;
    logp("q header: %d", VirtualQuery(p, &hb, sizeof hb));
    logp("header prot: %s", pn(hb.Protect));
    MEMORY_BASIC_INFORMATION tb;
    logp("q text: %d", VirtualQuery(p + 0x1000, &tb, sizeof tb));
    logp("text prot: %s", pn(tb.Protect));
    logp("RESULT: prot sampled");
    return TRUE;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID x) { (void)h; (void)r; (void)x; return TRUE; }
