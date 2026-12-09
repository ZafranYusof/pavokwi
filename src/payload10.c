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
    case PAGE_EXECUTE_READ: return "RX";  case PAGE_EXECUTE_READWRITE: return "RWX";
    case PAGE_READWRITE: return "RW";     case PAGE_READONLY: return "R";
    case PAGE_EXECUTE: return "X";        case PAGE_NOACCESS: return "NO";
    default: return "?";
    }
}

__declspec(dllexport) BOOL WINAPI PvkStart(void *base)
{
    f = CreateFileA(getenv("PVK_LOG"), GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0);
    unsigned char *p = (unsigned char *)base;
    logp("=== fasa 6: stomp consistency ===");

    unsigned int lf = *(unsigned int *)(p + 0x3C);
    logp("e_lfanew        : %08x", lf);
    if (lf < 0x40 || lf > 0x400) { logp("RESULT: lfanew bad"); return TRUE; }

    unsigned int nsec = *(unsigned short *)(p + lf + 6);
    unsigned short optsz = *(unsigned short *)(p + lf + 20);
    logp("sections        : %u  optsize: %u", nsec, optsz);
    if (nsec == 0 || nsec > 16) { logp("RESULT: section count bad"); return TRUE; }

    unsigned char *sh = p + lf + 24 + optsz;
    int match = 0, mismatch = 0;
    MEMORY_BASIC_INFORMATION mb;
    for (unsigned int i = 0; i < nsec; i++) {
        unsigned char *h = sh + 40*i;
        char nm[9] = {0}; for (int c = 0; c < 8; c++) nm[c] = h[c];
        unsigned int va = *(unsigned int *)(h + 12);
        unsigned int vr = *(unsigned int *)(h + 8);
        unsigned int ch = *(unsigned int *)(h + 36);
        if (!VirtualQuery(p + va, &mb, sizeof mb)) { logp("  %-8s va=%05x query FAIL", nm, va); continue; }
        const char *real = pn(mb.Protect);
        int claims_exec = (ch & 0x20000000) != 0;
        int real_exec   = (mb.Protect & 0x10) || (mb.Protect & 0x20) || (mb.Protect & 0x40);
        int ok = (claims_exec == real_exec);
        logp("  %-8s va=%05x claims=%s real=%s %s", nm, va,
             claims_exec ? "exec" : "data", real, ok ? "MATCH" : "MISMATCH");
        if (ok) match++; else mismatch++;
        (void)vr;
    }
    logp("---");
    logp("match / mismatch: %d / %d", match, mismatch);
    logp("RESULT: %s", mismatch ? "still inconsistent" : "header matches memory");
    return TRUE;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID x) { (void)h; (void)r; (void)x; return TRUE; }
