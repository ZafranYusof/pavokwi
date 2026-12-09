#include <windows.h>
#include <stdarg.h>
#include <stdlib.h>

/* synthetic debug + loadcfg blocks so the directories are non-empty */
__declspec(align(16)) static unsigned char g_dbg[28] = {
    0,0,0,0,      /* Characteristics   */
    0,0,0,0,      /* TimeDateStamp     */
    0,0,           /* Major/Minor       */
    2,0,0,0,      /* Type = CODEVIEW   */
    0,0,0,0,      /* SizeOfData        */
    0,0,0,0,      /* AddressOfRawData  - filled at run time */
    0,0,0,0,      /* PointerToRawData  */
};
__declspec(align(16)) static unsigned int g_lcfg[32];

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
    logp("=== fasa 9: aux directories ===");
    logp("payload dbg blob %p size %d", g_dbg, (int)sizeof g_dbg);

    unsigned int lf = *(unsigned int *)(p + 0x3C);
    if (lf < 0x40 || lf > 0x400) { logp("lfanew bad"); return TRUE; }
    unsigned char *opt = p + lf + 24;

    struct { const char *n; unsigned int idx; } dirs[] = {
        { "certificate", 4 }, { "debug", 6 }, { "loadcfg", 10 },
    };
    MEMORY_BASIC_INFORMATION mb;
    int bad = 0;

    for (int i = 0; i < 3; i++) {
        unsigned int rva = *(unsigned int *)(opt + 112 + 8*dirs[i].idx);
        unsigned int sz  = *(unsigned int *)(opt + 112 + 8*dirs[i].idx + 4);
        logp("%-11s rva=%05x sz=%u", dirs[i].n, rva, sz);
        if (!sz) { logp("  (absent)"); continue; }
        if (dirs[i].idx == 4) {
            logp("  cert = file offset, size %u", sz);
            logp("  multiple of 8: %s", (sz % 8 == 0) ? "YES" : "NO");
            if (sz % 8) bad++;
        } else {
            int in = VirtualQuery(p + rva, &mb, sizeof mb) && mb.State == MEM_COMMIT;
            logp("  mapped: %s", in ? "YES" : "NO");
            if (!in) { bad++; continue; }
            if (dirs[i].idx == 6) {
                unsigned int raw = *(unsigned int *)(p + rva + 24);
                unsigned int typ = *(unsigned int *)(p + rva + 12);
                logp("  debug type %u raw %05x %s", typ, raw, raw ? "set" : "ZERO");
                if (!raw) bad++;
            }
        }
    }
    logp("---");
    logp("problems        : %d", bad);
    logp("RESULT: %s", bad ? "aux directories still broken" : "aux directories consistent");
    return TRUE;
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID x) { (void)h; (void)r; (void)x; return TRUE; }
