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
    logp("=== fasa 10: header size rules ===");

    unsigned int lf = *(unsigned int *)(p + 0x3C);
    unsigned int nsec = *(unsigned short *)(p + lf + 6);
    unsigned short optsz = *(unsigned short *)(p + lf + 20);
    unsigned char *opt = p + lf + 24;
    unsigned int soh = *(unsigned int *)(opt + 60);
    unsigned int fal = *(unsigned int *)(opt + 36);
    unsigned int soi = *(unsigned int *)(opt + 56);
    unsigned int need = lf + 24 + optsz + nsec*40;

    logp("SizeOfHeaders   : %05x  file align %x", soh, fal);
    logp("table really ends: %05x", need);
    logp("contains table  : %s", soh >= need ? "YES" : "NO");
    logp("multiple of align: %s", (fal && soh % fal == 0) ? "YES" : "NO");

    int bad = 0;
    if (soh < need) { logp("FAIL header too small"); bad++; }
    if (fal && soh % fal) { logp("FAIL misaligned"); bad++; }

    unsigned char *sh = p + lf + 24 + optsz;
    int inside = 0;
    for (unsigned int i = 0; i < nsec; i++) {
        unsigned int raw = *(unsigned int *)(sh + 40*i + 20);
        unsigned int va  = *(unsigned int *)(sh + 40*i + 12);
        unsigned int vs  = *(unsigned int *)(sh + 40*i + 8);
        if (raw && raw < soh) { logp("  raw %05x inside header (fail)", raw); inside++; }
        if (va && va + vs > soi) { logp("  sect %u ends past image (fail)", i); bad++; }
    }
    if (inside) bad += inside;
    logp("---");
    logp("problems        : %d", bad);
    logp("RESULT: %s", bad ? "header size still wrong" : "header size rules met");
    return TRUE;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID x) { (void)h; (void)r; (void)x; return TRUE; }
