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
    unsigned char *k32e = 0, *ourse = 0;
    for (int k = 0; k < 40; k++) {
        void *b = *(void **)(cur + 0x30);
        if (b == GetModuleHandleA("kernel32.dll")) k32e = cur;
        if (b == base) ourse = cur;
        cur = *(unsigned char **)cur;
        if ((void*)cur == (void*)ldr) break;
    }
    if (!k32e || !ourse) { lg("h: entri hilang\r\n"); return TRUE; }
    unsigned char *hl = *(unsigned char **)(k32e + 0x70);
    /* find the loader's table: heap slot pointing at hl */
    MEMORY_BASIC_INFORMATION mbi = {0};
    unsigned char *addr = 0;
    unsigned char *slot = 0;
    while (VirtualQuery(addr, &mbi, sizeof mbi)) {
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
            (mbi.Protect == PAGE_READWRITE) && mbi.RegionSize <= 0x800000) {
            unsigned char *p = (unsigned char *)mbi.BaseAddress;
            for (unsigned long k = 0; k + 8 <= mbi.RegionSize; k += 8) {
                if (*(unsigned char **)(p + k) == hl) { slot = p + k; break; }
            }
        }
        if (slot) break;
        addr = (unsigned char *)mbi.BaseAddress + mbi.RegionSize;
    }
    if (!slot) { lg("h: slot tiada\r\n"); return TRUE; }
    lg("h: slot jumpa\r\n");
    /* find the real table: a bucket whose Flink == hl. tbl = that slot - 18*16. */
    unsigned char *tbl = 0;
    MEMORY_BASIC_INFORMATION m2 = {0};
    unsigned char *a2 = 0;
    while (VirtualQuery(a2, &m2, sizeof m2)) {
        if (m2.State == MEM_COMMIT && m2.Type == MEM_PRIVATE &&
            (m2.Protect == PAGE_READWRITE) && m2.RegionSize <= 0x800000) {
            unsigned char *p = (unsigned char *)m2.BaseAddress;
            for (unsigned long k = 0; k + 8 <= m2.RegionSize; k += 8) {
                if (*(unsigned char **)(p + k) == hl) {
                    tbl = (p + k) - 18*16;
                    break;
                }
            }
        }
        if (tbl) break;
        a2 = (unsigned char *)m2.BaseAddress + m2.RegionSize;
    }
    if (!tbl) { lg("h: tbl tiada\r\n"); return TRUE; }
    {
        unsigned char *f18 = *(unsigned char **)(tbl + 18*16);
        wsprintfA(q, "h: tbl=%p b18.Flink=%p k32hl=%p\r\n", tbl, f18, hl);
        lg(q);
    }
    lg("h: tbl ok\r\n");
    lg("h: sebelum insert\r\n");
    lg("h: sebelum bp\r\n");
    for (int z = 0; z < 32; z++) {
        wsprintfA(q, "h: t%02d %p %p\r\n", z,
                  *(unsigned char **)(tbl + z*16), *(unsigned char **)(tbl + z*16 + 8));
        lg(q);
    }
    unsigned char *bp = tbl + 27*16;
    unsigned char *ourshl = ourse + 0x70;
    lg("h: sebelum first\r\n");
    /* bucket head bp is a LIST_ENTRY anchor: Flink -> first element.
       Insert at the FRONT of the bucket. */
    unsigned char *first = *(unsigned char **)bp;
    if (!first) first = bp;   /* empty bucket: anchor to itself */
    {
        char q4[200];
        wsprintfA(q4, "h: first=%p bp=%p ourshl=%p\r\n", first, bp, ourshl);
        lg(q4);
    }
    if (!first) first = bp;                  /* empty bucket: self-anchored */
    lg("h: tulis A\r\n");
    *(unsigned char **)ourshl = first;        /* Flink = old first */
    lg("h: tulis B\r\n");
    *(unsigned char **)(ourshl + 8) = bp;     /* Blink = head anchor */
    lg("h: tulis C\r\n");
    *(unsigned char **)(first + 8) = ourshl;  /* old first Blink = us */
    lg("h: tulis D\r\n");
    *(unsigned char **)bp = ourshl;           /* head Flink = us */
    lg("h: tulis E\r\n");
    lg("h: insert depan ok\r\n");
    wsprintfA(q, "h: insert bp=%p\r\n", bp); lg(q);
    /* verify our entry is in the bucket chain */
    unsigned char *w = *(unsigned char **)(bp + 8);
    for (int z = 0; z < 3; z++) {
        wsprintfA(q, "h: chain%d %p\r\n", z, w); lg(q);
        w = *(unsigned char **)w;
    }
    lg("h: sebelum gmh\r\n");
    /* find where our HashLinks is referenced (the table the loader searches) */
    unsigned char *ourhl = ourse + 0x70;
    MEMORY_BASIC_INFORMATION m3 = {0};
    unsigned char *a3 = 0;
    int refs = 0;
    while (VirtualQuery(a3, &m3, sizeof m3)) {
        if (m3.State == MEM_COMMIT && m3.Type == MEM_PRIVATE &&
            (m3.Protect == PAGE_READWRITE) && m3.RegionSize <= 0x800000) {
            unsigned char *p = (unsigned char *)m3.BaseAddress;
            for (unsigned long k = 0; k + 8 <= m3.RegionSize; k += 8) {
                if (*(unsigned char **)(p + k) == ourhl) {
                    wsprintfA(q, "h: ref %p (base %p+%lx)\r\n", p + k, p, k);
                    lg(q);
                    if (refs == 2) {
                        /* dump 8 slots around this one */
                        for (int z = -4; z <= 4; z++) {
                            wsprintfA(q, "h: r%03d %p\r\n", z + 50,
                                      *(unsigned char **)(p + k + z*8));
                            lg(q);
                        }
                    }
                    if (++refs > 6) break;
                }
            }
        }
        if (refs > 6) break;
        a3 = (unsigned char *)m3.BaseAddress + m3.RegionSize;
    }
    if (!refs) lg("h: tiada ref\r\n");
    /* dump around the last ref we saw */
    {
        unsigned char *rp = (unsigned char *)0x4736FFF3A8;  /* placeholder, will be overwritten below */
        (void)rp;
    }
    HMODULE gm = GetModuleHandleA("pvk.dll");
    lg("h: selepas gmh\r\n");
    /* also try the loader API */
    HMODULE nt2 = GetModuleHandleA("ntdll.dll");
    typedef long (__stdcall *pByName)(void *, void *, void **);
    pByName fb = (pByName)GetProcAddress(nt2, "LdrGetDllHandleByName");
    static WCHAR pn2[] = L"pvk.dll";
    struct { USHORT L, M; WCHAR *B; } up2 = { 14, 16, pn2 };
    void *o2 = 0;
    long st2 = fb ? fb(0, &up2, &o2) : -999;
    wsprintfA(q, "h: ByName st=%08x out=%p\r\n", (unsigned)st2, o2); lg(q);
    wsprintfA(q, "h: GetModuleHandle(pvk.dll)=%p base=%p\r\n", (void*)gm, (void*)base); lg(q);
    return TRUE;
}
