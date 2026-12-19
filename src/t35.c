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
    unsigned char *hl = *(unsigned char **)(k32e + 0x70);
    unsigned char *other = *(unsigned char **)hl;
    wsprintfA(q, "h: hl=%p other=%p\r\n", hl, other); lg(q);
    /* scan heap-ish private regions carefully (skip guard pages) */
    MEMORY_BASIC_INFORMATION mbi = {0};
    unsigned char *addr = 0;
    int found = 0, regions = 0;
    while (VirtualQuery(addr, &mbi, sizeof mbi)) {
        unsigned long long bs = (unsigned long long)mbi.BaseAddress;
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
            (mbi.Protect == PAGE_READWRITE) && mbi.RegionSize <= 0x800000) {
            unsigned char *p = (unsigned char *)mbi.BaseAddress;
            regions++;
            for (unsigned long k = 0; k + 8 <= mbi.RegionSize; k += 8) {
                unsigned char *v = *(unsigned char **)(p + k);
                if (v == hl || v == other) {
                    wsprintfA(q, "h: slot %p -> %s\r\n", p + k, v == hl ? "hl" : "other");
                    lg(q);
                    if (++found > 4) break;
                }
            }
        }
        addr = (unsigned char *)mbi.BaseAddress + mbi.RegionSize;
        if (found > 4) break;
    }
    wsprintfA(q, "h: regions=%d found=%d\r\n", regions, found); lg(q);
    return TRUE;
}
