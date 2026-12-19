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
    /* what does ntdll's own node look like at +0x98..+0xA8? */
    unsigned char *peb;
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    unsigned char *cur = *(unsigned char **)(ldr + 0x10);
    for (int k = 0; k < 40; k++) {
        if (*(void **)(cur + 0x30) == GetModuleHandleA("ntdll.dll")) {
            for (int o = 0x98; o <= 0xA8; o += 8) {
                wsprintfA(q, "h: nt +%02X -> %p\r\n", o, *(void **)(cur + o));
                lg(q);
            }
            break;
        }
        cur = *(unsigned char **)cur;
        if ((void*)cur == (void*)ldr) break;
    }
    return TRUE;
}
