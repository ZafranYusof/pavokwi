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
    char q[220];
    /* dump the 0xC0..0xF0 window of our entry - that is where the index node lives */
    unsigned char *o = (unsigned char *)0;
    /* find our entry by base via the list we already know works */
    unsigned char *peb;
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    unsigned char *cur = *(unsigned char **)(ldr + 0x10);
    for (int k = 0; k < 40; k++) {
        if (*(void **)(cur + 0x30) == base) { o = cur; break; }
        cur = *(unsigned char **)cur;
        if ((void*)cur == (void*)ldr) break;
    }
    if (!o) { lg("h: tiada entri\r\n"); return TRUE; }
    for (int w = 0; w < 8; w++) {
        unsigned char *p = o + 0xC8 + w*8;
        wsprintfA(q, "h: +%X %p\r\n", 0xC8 + w*8, *(void**)p);
        lg(q);
    }
    return TRUE;
}
