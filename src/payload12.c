#include <windows.h>
#include <stdarg.h>
#include <stdlib.h>

struct RES { unsigned int rva, sz; };

static HANDLE f;
static void logp(const char *fm, ...)
{
    char b[420]; va_list a; va_start(a, fm);
    int n = wvsprintfA(b, fm, a); va_end(a);
    if (n > 0) { b[n] = 13; b[n+1] = 10; DWORD w; WriteFile(f, b, n+2, &w, 0); }
}

/* does the on-disk model still describe resources here? */
__declspec(dllexport) BOOL WINAPI PvkStart(void *base)
{
    f = CreateFileA(getenv("PVK_LOG"), GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0);
    unsigned char *p = (unsigned char *)base;
    logp("=== fasa 8: resource directory ===");

    unsigned int lf = *(unsigned int *)(p + 0x3C);
    if (lf < 0x40 || lf > 0x400) { logp("lfanew bad %08x", lf); return TRUE; }
    unsigned char *opt = p + lf + 24;
    unsigned int rs_rva = *(unsigned int *)(opt + 112 + 8*2);
    unsigned int rs_sz  = *(unsigned int *)(opt + 112 + 8*2 + 4);
    logp("rsrc dir        : rva=%05x sz=%u", rs_rva, rs_sz);

    if (!rs_rva || !rs_sz) { logp("RESULT: resource dir gone from header"); return TRUE; }

    /* walk the top level: IMAGE_RESOURCE_DIRECTORY + entries must still parse */
    unsigned char *d = p + rs_rva;
    unsigned int named = *(unsigned short *)(d + 12);
    unsigned int ids   = *(unsigned short *)(d + 14);
    logp("rsrc entries    : named=%u id=%u", named, ids);
    if (named + ids == 0 || named + ids > 64) { logp("RESULT: resource table unreadable"); return TRUE; }

    /* every entry offset must land inside the mapped image */
    MEMORY_BASIC_INFORMATION mb;
    int okc = 0, badc = 0;
    for (unsigned int i = 0; i < named + ids; i++) {
        unsigned int name = *(unsigned int *)(d + 16 + 8*i);
        unsigned int off  = *(unsigned int *)(d + 20 + 8*i);
        int is_dir = (off & 0x80000000) != 0;
        unsigned int rel = off & 0x7FFFFFFF;
        int inside = VirtualQuery(d + rel, &mb, sizeof mb) && mb.State == MEM_COMMIT;
        logp("  entry %u name=%08x dir=%d rel=%05x %s", i, name, is_dir, rel, inside ? "ok" : "BAD");
        if (inside) okc++; else badc++;
    }
    logp("readable / bad  : %d / %d", okc, badc);
    logp("RESULT: %s", badc ? "resource tree broken" : "resource tree intact");
    return TRUE;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID x) { (void)h; (void)r; (void)x; return TRUE; }
