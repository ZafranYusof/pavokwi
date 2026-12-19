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
    unsigned char *k32e = 0;
    for (int k = 0; k < 40; k++) {
        if (*(void **)(cur + 0x30) == GetModuleHandleA("kernel32.dll")) { k32e = cur; break; }
        cur = *(unsigned char **)cur;
        if ((void*)cur == (void*)ldr) break;
    }
    if (!k32e) { lg("h: k32 tiada\r\n"); return TRUE; }
    unsigned char *hl = k32e + 0x70;
    unsigned char *ddag = *(unsigned char **)(k32e + 0x98);
    unsigned char *nt = (unsigned char *)GetModuleHandleA("ntdll.dll");
    unsigned char *tbl;
    tbl = nt + 0x1d80e0;
    wsprintfA(q, "h: tbl=%p\r\n", tbl); lg(q);
    /* find our entry */
    unsigned char *ourse = 0;
    cur = *(unsigned char **)(ldr + 0x10);
    for (int k = 0; k < 60; k++) {
        if (*(void **)(cur + 0x30) == (void*)base) { ourse = cur; break; }
        cur = *(unsigned char **)cur;
        if ((void*)cur == (void*)ldr) break;
    }
    if (!ourse) { lg("h: our entry hilang\r\n"); return TRUE; }
    /* insert our entry into bucket 27 (hash c494bc5b & 31 = 27) */
    unsigned char *bp = tbl + 27*16;
    unsigned char *ourshl = (unsigned char *)ourse + 0x70;
    unsigned char *first = *(unsigned char **)bp;
    if (!first || first == bp) first = bp;   /* empty bucket */
    *(unsigned char **)ourshl = first;        /* Flink = old first */
    *(unsigned char **)(ourshl + 8) = bp;     /* Blink = head */
    *(unsigned char **)(first + 8) = ourshl;  /* old first Blink = us */
    *(unsigned char **)bp = ourshl;           /* head Flink = us */
    /* fix BaseDllName to "PVK.DLL" (no path) and set hash */
    {
        unsigned char *e = ourse;
        unsigned short *buf = *(unsigned short **)(e + 0x50);
        const char *nm = "PVK.DLL";
        for (int i = 0; i < 7; i++) buf[i] = (unsigned short)nm[i];
        buf[7] = 0;
        *(unsigned short *)(e + 0x48) = 14;   /* Length in bytes */
        *(unsigned short *)(e + 0x4A) = 16;   /* MaximumLength */
        *(unsigned int *)(e + 0x108) = 0xc494bc5b;
    }
    wsprintfA(q, "h: insert bp=%p first=%p\r\n", bp, first); lg(q);
    /* dump our entry fields */
    {
        unsigned char *e = ourse;
        wsprintfA(q, "h: our name len=%u buf=%p\r\n", *(unsigned short *)(e + 0x48), *(void **)(e + 0x50)); lg(q);
        wsprintfA(q, "h: our hash=%08x\r\n", *(unsigned int *)(e + 0x108)); lg(q);
        wsprintfA(q, "h: full len=%u buf=%p\r\n", *(unsigned short *)(e + 0x58), *(void **)(e + 0x60)); lg(q);
        wsprintfA(q, "h: flags=%08x\r\n", *(unsigned int *)(e + 0x68)); lg(q);
        wsprintfA(q, "h: ddag=%p\r\n", *(void **)(e + 0x98)); lg(q);
        wsprintfA(q, "h: base=%p size=%p\r\n", *(void **)(e + 0x30), *(void **)(e + 0x38)); lg(q);
        wsprintfA(q, "h: our hl F=%p B=%p\r\n", *(void **)(e + 0x70), *(void **)(e + 0x78)); lg(q);
        /* check the name buffer content */
        unsigned char *buf = *(unsigned char **)(e + 0x50);
        if (buf) {
            char w[80]; int n = *(unsigned short *)(e + 0x48) / 2;
            if (n > 30) n = 30;
            for (int i = 0; i < n; i++) { unsigned short c = *(unsigned short *)(buf + i*2); w[i] = (char)c; }
            w[n] = 0;
            wsprintfA(q, "h: our name='%s'\r\n", w); lg(q);
        }
    }
    HMODULE gm = GetModuleHandleA("pvk.dll");
    wsprintfA(q, "h: GetModuleHandle(pvk.dll)=%p base=%p\r\n", (void*)gm, (void*)base); lg(q);
    /* try LdrGetDllHandleByName with the same name */
    {
        typedef long (__stdcall *pBN)(void *, void *, void **);
        pBN f = (pBN)GetProcAddress((HMODULE)GetModuleHandleA("ntdll.dll"), "LdrGetDllHandleByName");
        static WCHAR pn[] = L"pvk.dll";
        struct { USHORT L, M; WCHAR *B; } up = { 14, 16, pn };
        void *o = 0;
        long st = f ? f(0, &up, &o) : -999;
        wsprintfA(q, "h: ByName st=%08x out=%p\r\n", (unsigned)st, o); lg(q);
        /* also try uppercase name */
        static WCHAR pu[] = L"PVK.DLL";
        struct { USHORT L, M; WCHAR *B; } up2 = { 14, 16, pu };
        void *o2 = 0;
        long st2 = f ? f(0, &up2, &o2) : -999;
        wsprintfA(q, "h: ByName upper st=%08x out=%p\r\n", (unsigned)st2, o2); lg(q);
    }
    for (int z = 0; z < 32; z++) {
        wsprintfA(q, "h: b%02d F=%p B=%p\r\n", z,
                  *(unsigned char **)(tbl + z*16), *(unsigned char **)(tbl + z*16 + 8));
        lg(q);
    }
    /* scan all committed RW memory for pointers to k32e, hl, ddag */
    MEMORY_BASIC_INFORMATION mbi = {0};
    unsigned char *addr = 0;
    int n1 = 0, n2 = 0, n3 = 0;
    unsigned char *firstE = 0;
    while (VirtualQuery(addr, &mbi, sizeof mbi)) {
        if (mbi.State == MEM_COMMIT && (mbi.Protect & 0xFF) == PAGE_READWRITE &&
            mbi.RegionSize <= 0x4000000) {
            unsigned char *p = (unsigned char *)mbi.BaseAddress;
            for (unsigned long k = 0; k + 8 <= mbi.RegionSize && !firstE; k += 8) {
                unsigned char *v = *(unsigned char **)(p + k);
                if (v == k32e) { if (!firstE) firstE = p + k; if (n1 < 6) { wsprintfA(q, "h: E %p\r\n", p + k); lg(q); } n1++; }
                if (v == hl)   { if (n2 < 6) { wsprintfA(q, "h: H %p\r\n", p + k); lg(q); } n2++; }
                if (v == ddag) { if (n3 < 6) { wsprintfA(q, "h: D %p\r\n", p + k); lg(q); } n3++; }
            }
        }
        addr = (unsigned char *)mbi.BaseAddress + mbi.RegionSize;
    }
    wsprintfA(q, "h: n1=%d n2=%d n3=%d\r\n", n1, n2, n3); lg(q);
    lg("h: scan siap\r\n");
    /* dump the region around the first E hit */
    if (firstE) {
        unsigned char *base = (unsigned char *)((unsigned long long)firstE & ~0xFFF);
        for (int o = 0; o < 0x400; o += 8) {
            wsprintfA(q, "h: r%03X %p\r\n", o, *(unsigned char **)(base + o));
            lg(q);
        }
    }
    return TRUE;
}
