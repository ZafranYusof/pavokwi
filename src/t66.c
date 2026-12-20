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
    unsigned char *peb; __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    unsigned char *cur = *(unsigned char **)(ldr + 0x10);
    unsigned char *our = 0, *k32e = 0;
    void *k32 = GetModuleHandleA("kernel32.dll");
    for (int k = 0; k < 200; k++) {
        if (*(void **)(cur + 0x30) == (void *)base) our = cur;
        if (*(void **)(cur + 0x30) == k32) k32e = cur;
        cur = *(unsigned char **)cur;
        if ((void *)cur == (void *)ldr) break;
    }
    for (int k = 0x60; k < 0xC8; k += 8) {
        unsigned int alo = *(unsigned int *)(our + k), ahi = *(unsigned int *)(our + k + 4);
        unsigned int blo = *(unsigned int *)(k32e + k), bhi = *(unsigned int *)(k32e + k + 4);
        wsprintfA(q, "h: +%03x ours=%08x%08x k32=%08x%08x\r\n", k, ahi, alo, bhi, blo); lg(q);
    }
    wsprintfA(q, "h: ddag ours=%p k32=%p\r\n", *(void **)(our + 0x98), *(void **)(k32e + 0x98)); lg(q);
    return TRUE;
}
