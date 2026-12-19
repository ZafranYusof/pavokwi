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
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef long (__stdcall *pHash)(void *, unsigned char, unsigned long, unsigned long *);
    pHash hf = (pHash)GetProcAddress(nt, "RtlHashUnicodeString");
    static WCHAR kn[] = L"KERNEL32.DLL";
    struct { USHORT L, M; WCHAR *B; } uk = { 24, 26, kn };
    unsigned long hk = 0; hf(&uk, 1, 0, &hk);
    unsigned int idx = (unsigned int)hk & 31;
    /* scan heap for the bucket array: a slot whose value == hl, and the slot
       BEFORE it (the bucket head) must also be a heap pointer */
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
    /* the bucket head is at slot - idx*16; verify its neighbours look like buckets */
    /* dump 3 slots around the found slot to understand the layout */
    for (int z = -2; z <= 2; z++) {
        unsigned char *v = *(unsigned char **)(slot + z*8);
        wsprintfA(q, "h: slot%+d %p\r\n", z, v); lg(q);
    }
    unsigned char *tbl = slot - idx * 16;
    wsprintfA(q, "h: slot=%p idx=%u tbl=%p\r\n", slot, idx, tbl); lg(q);
    /* now insert our entry into the correct bucket: head at tbl+idx*16 */
    static WCHAR pn[] = L"PVK.DLL";
    struct { USHORT L, M; WCHAR *B; } up = { 14, 16, pn };
    unsigned long hp = 0; hf(&up, 1, 0, &hp);
    unsigned int ip = (unsigned int)hp & 31;
    unsigned char *bp = tbl + ip*16;
    unsigned char *ourshl = ourse + 0x70;
    wsprintfA(q, "h: sebelum tulis bp=%p\r\n", bp); lg(q);
    unsigned char *last = *(unsigned char **)(bp + 8);
    wsprintfA(q, "h: last=%p\r\n", last); lg(q);
    *(unsigned char **)ourshl = bp;
    *(unsigned char **)(ourshl + 8) = last;
    *(unsigned char **)last = ourshl;
    *(unsigned char **)(bp + 8) = ourshl;
    wsprintfA(q, "h: pvk idx=%u bp=%p\r\n", ip, bp); lg(q);
    HMODULE gm = GetModuleHandleA("pvk.dll");
    wsprintfA(q, "h: GetModuleHandle(pvk.dll)=%p base=%p\r\n", (void*)gm, (void*)base); lg(q);
    /* dump the chain we wrote */
    unsigned char *walk = *(unsigned char **)(bp + 8);
    for (int z = 0; z < 4; z++) {
        wsprintfA(q, "h: chain%d %p\r\n", z, walk); lg(q);
        walk = *(unsigned char **)walk;
    }
    /* try the loader API again */
    typedef long (__stdcall *pLGD)(void *, void *, void *, void **);
    pLGD fg = (pLGD)GetProcAddress(nt, "LdrGetDllHandle");
    static WCHAR pn2[] = L"pvk.dll";
    struct { USHORT L, M; WCHAR *B; } up2 = { 14, 16, pn2 };
    void *o = 0;
    long st = fg ? fg(0, 0, &up2, &o) : -999;
    wsprintfA(q, "h: LdrGetDllHandle st=%08x out=%p\r\n", (unsigned)st, o); lg(q);
    return TRUE;
}
