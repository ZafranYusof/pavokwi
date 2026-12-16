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
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    unsigned char *peb;
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    unsigned char *cur = *(unsigned char **)(ldr + 0x10);
    unsigned char *hl = 0, *ours = 0;
    for (int k = 0; k < 40; k++) {
        if (*(void **)(cur + 0x30) == (void *)nt)   hl   = *(unsigned char **)(cur + 0x70);
        if (*(void **)(cur + 0x30) == (void *)base) ours = cur;
        cur = *(unsigned char **)cur;
        if ((void*)cur == (void*)ldr) break;
    }
    char q[260];
    if (!ours) { lg("h: ours tiada dlm senarai\r\n"); return TRUE; }
    unsigned h = *(unsigned *)(ours + 0x80);
    wsprintfA(q, "h: h=%08x idx=%u\r\n", h, h & 31);
    lg(q);
    unsigned char *tbl = hl - (0x363d4cb0u & 31) * 16;
    wsprintfA(q, "h: tbl=%p hl=%p\r\n", tbl, hl);
    lg(q);
    /* walk the bucket our hash selects and look for our own HashLinks */
    unsigned char *bp = tbl + (h & 31) * 16;
    unsigned char *p = *(unsigned char **)bp;
    int found = 0, steps = 0;
    while (p && p != bp && steps < 95) {
        if (p == ours + 0x70) { found = 1; break; }
        p = *(unsigned char **)p;
        steps++;
    }
    wsprintfA(q, "h: bucket=%p found=%d steps=%d\r\n", bp, found, steps);
    lg(q);
    return TRUE;
}
