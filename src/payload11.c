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
    case PAGE_EXECUTE_READ: return "RX";  case PAGE_READWRITE: return "RW";
    case PAGE_READONLY: return "R";       default: return "?";
    }
}

__declspec(dllexport) BOOL WINAPI PvkStart(void *base)
{
    f = CreateFileA(getenv("PVK_LOG"), GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0);
    unsigned char *p = (unsigned char *)base;
    logp("=== fasa 7: header arithmetic ===");

    unsigned int lf = *(unsigned int *)(p + 0x3C);
    unsigned int nsec = *(unsigned short *)(p + lf + 6);
    unsigned short optsz = *(unsigned short *)(p + lf + 20);
    unsigned char *opt = p + lf + 24;
    unsigned int sizeimg = *(unsigned int *)(opt + 56);
    unsigned int sizehdr = *(unsigned int *)(opt + 60);
    unsigned int salign  = *(unsigned int *)(opt + 32);
    unsigned int falign  = *(unsigned int *)(opt + 36);
    unsigned int need_hdr = lf + 24 + optsz + nsec * 40;

    logp("sections        : %u", nsec);
    logp("SizeOfHeaders   : %05x (need %05x)", sizehdr, need_hdr);
    logp("headers contain sections: %s", sizehdr >= need_hdr ? "YES" : "NO");
    logp("SizeOfImage     : %06x", sizeimg);
    logp("sect align      : %05x  aligned ok: %s", salign, (sizeimg % salign == 0) ? "YES" : "NO");
    logp("file align      : %05x", falign);

    /* header block must not overlap the first section's raw area */
    int overlap = 0;
    unsigned char *sh = p + lf + 24 + optsz;
    for (unsigned int i = 0; i < nsec; i++) {
        unsigned int raw = *(unsigned int *)(sh + 40*i + 20);
        if (raw && raw < sizehdr) { logp("  raw %05x sits inside the header", raw); overlap++; }
    }
    logp("raw/header overlap: %d", overlap);

    /* every section still has to be mapped where it claims */
    int bad = 0;
    MEMORY_BASIC_INFORMATION mb;
    for (unsigned int i = 0; i < nsec; i++) {
        unsigned int va = *(unsigned int *)(sh + 40*i + 12);
        if (!VirtualQuery(p + va, &mb, sizeof mb) || mb.State != MEM_COMMIT) bad++;
    }
    logp("uncommitted sects  : %d", bad);

    int ok = (sizehdr >= need_hdr) && (sizeimg % salign == 0) && !overlap && !bad;
    logp("RESULT: %s", ok ? "header arithmetic consistent" : "still broken");
    return TRUE;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID x) { (void)h; (void)r; (void)x; return TRUE; }
