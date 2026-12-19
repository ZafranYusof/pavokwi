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
    unsigned char *peb;
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    unsigned char *cur = *(unsigned char **)(ldr + 0x10);
    unsigned char *ourse = 0;
    for (int k = 0; k < 80; k++) {
        if (*(void **)(cur + 0x30) == (void*)base) { ourse = cur; break; }
        cur = *(unsigned char **)cur;
        if ((void*)cur == (void*)ldr) break;
    }
    if (!ourse) { lg("h: entry hilang\r\n"); return TRUE; }
    unsigned char *nt = (unsigned char *)GetModuleHandleA("ntdll.dll");
    unsigned char *tbl = nt + 0x1d80e0;
    unsigned char *bp = tbl + 27*16;
    unsigned char *ourshl = ourse + 0x70;
    /* set name + hash */
    {
        unsigned short *buf = *(unsigned short **)(ourse + 0x50);
        const char *nm = "PVK.DLL";
        for (int i = 0; i < 7; i++) buf[i] = (unsigned short)nm[i];
        buf[7] = 0;
        *(unsigned short *)(ourse + 0x48) = 14;
        *(unsigned short *)(ourse + 0x4A) = 16;
        *(unsigned int *)(ourse + 0x108) = 0xc494bc5b;
        unsigned short *fb = *(unsigned short **)(ourse + 0x60);
        if (fb) {
            for (int i = 0; i < 7; i++) fb[i] = (unsigned short)nm[i];
            fb[7] = 0;
            *(unsigned short *)(ourse + 0x58) = 14;
            *(unsigned short *)(ourse + 0x5A) = 16;
        }
    }
    /* insert */
    unsigned char *first = *(unsigned char **)bp;
    if (!first) first = bp;
    *(unsigned char **)ourshl = first;
    *(unsigned char **)(ourshl + 8) = bp;
    *(unsigned char **)(first + 8) = ourshl;
    *(unsigned char **)bp = ourshl;
    /* walk bucket 27 */
    unsigned char *w = *(unsigned char **)bp;
    for (int z = 0; z < 5; z++) {
        unsigned char *e = w - 0x70;
        wsprintfA(q, "h: w%d e=%p hash=%08x len=%u\r\n", z, e,
                  *(unsigned int *)(e + 0x108), *(unsigned short *)(e + 0x48));
        lg(q);
        if (w == bp) break;
        w = *(unsigned char **)w;
    }
    /* verify our entry fields */
    {
        unsigned char *e = ourse;
        wsprintfA(q, "h: e=%p nameLen=%u buf=%p hash=%08x\r\n", e,
                  *(unsigned short *)(e + 0x48), *(void **)(e + 0x50), *(unsigned int *)(e + 0x108)); lg(q);
        unsigned short *b = *(unsigned short **)(e + 0x50);
        char w[40]; int n = *(unsigned short *)(e + 0x48) / 2;
        if (n > 30) n = 30;
        for (int i = 0; i < n; i++) { unsigned short c = *(unsigned short *)(b + i); w[i] = (char)c; }
        w[n] = 0;
        wsprintfA(q, "h: name='%s'\r\n", w); lg(q);
    }
    {
        unsigned char *dd = *(unsigned char **)(ourse + 0x98);
        if (dd) {
            wsprintfA(q, "h: ddag=%p state=%x loadcount=%x\r\n", dd,
                      *(unsigned int *)(dd + 0x38), *(unsigned int *)(dd + 0x18)); lg(q);
            *(unsigned int *)(dd + 0x38) = 9;
            lg("h: state set 9\r\n");
        }
    }
    HMODULE gm = GetModuleHandleA("pvk.dll");
    wsprintfA(q, "h: gmh=%p\r\n", (void*)gm); lg(q);
    {
        typedef long (__stdcall *pBN)(void *, void *, void **);
        pBN f = (pBN)GetProcAddress((HMODULE)GetModuleHandleA("ntdll.dll"), "LdrGetDllHandleByName");
        static WCHAR pn[] = L"pvk.dll";
        struct { USHORT L, M; WCHAR *B; } up = { 14, 16, pn };
        void *o = 0;
        long st = f ? f(0, &up, &o) : -999;
        wsprintfA(q, "h: ByName st=%08x out=%p\r\n", (unsigned)st, o); lg(q);
    }
    return TRUE;
}
