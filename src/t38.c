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
    MEMORY_BASIC_INFORMATION mbi = {0};
    unsigned char *addr = 0;
    unsigned char *slot = 0;
    while (VirtualQuery(addr, &mbi, sizeof mbi)) {
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
            (mbi.Protect == PAGE_READWRITE) && mbi.RegionSize <= 0x800000) {
            unsigned char *p = (unsigned char *)mbi.BaseAddress;
            for (unsigned long k = 0; k + 8 <= mbi.RegionSize; k += 8) {
                if (*(unsigned char **)p + k == hl) { slot = p + k; break; }
            }
        }
        if (slot) break;
        addr = (unsigned char *)mbi.BaseAddress + mbi.RegionSize;
    }
    if (!slot) { lg("h: slot tiada\r\n"); return TRUE; }
    unsigned char *tbl = slot - idx * 16;
    wsprintfA(q, "h: tbl=%p idx=%u\r\n", tbl, idx); lg(q);
    /* dump 32 buckets */
    for (int z = 0; z < 32; z++) {
        unsigned char *v = *(unsigned char **)(tbl + z*16);
        wsprintfA(q, "h: b%02d %p\r\n", z, v);
        lg(q);
    }
    return TRUE;
}
