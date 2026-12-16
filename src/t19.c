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
    int shown = 0;
    for (int k = 0; k < 40; k++) {
        void *b = *(void **)(cur + 0x30);
        if (b && shown < 2) {
            unsigned l = *(unsigned short *)(cur + 0x48);
            unsigned l2 = *(unsigned short *)(cur + 0x58);
            wsprintfA(q, "h: e%d full_len=%u base_len=%u\r\n", k, l, l2);
            lg(q);
            shown++;
        }
        if (b == base) {
            unsigned l = *(unsigned short *)(cur + 0x48);
            unsigned l2 = *(unsigned short *)(cur + 0x58);
            wsprintfA(q, "h: OURS full_len=%u base_len=%u\r\n", l, l2);
            lg(q);
            break;
        }
        cur = *(unsigned char **)cur;
        if ((void*)cur == (void*)ldr) break;
    }
    return TRUE;
}
