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
    char q[260];
    /* walk the hash table and print every bucket's hash, to learn the real hash fn */
    unsigned char *peb;
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    unsigned char *cur = *(unsigned char **)(ldr + 0x10);
    int shown = 0;
    for (int k = 0; k < 40 && shown < 4; k++) {
        void *b = *(void **)(cur + 0x30);
        if (b) {
            unsigned h = *(unsigned *)(cur + 0x80);
            wsprintfA(q, "h: e%d hash=%08x base=%p\r\n", k, h, b);
            lg(q);
            shown++;
        }
        cur = *(unsigned char **)cur;
        if ((void*)cur == (void*)ldr) break;
    }
    return TRUE;
}
