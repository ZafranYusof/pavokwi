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
    unsigned char *theirs = 0, *ours = 0;
    for (int k = 0; k < 40; k++) {
        void *b = *(void **)(cur + 0x30);
        if (b == GetModuleHandleA("ntdll.dll")) theirs = cur;
        if (b == base) ours = cur;
        cur = *(unsigned char **)cur;
        if ((void*)cur == (void*)ldr) break;
    }
    if (!theirs || !ours) { lg("h: tiada\r\n"); return TRUE; }
    /* compare the two entries dword by dword, print only where they differ meaningfully */
    for (int off = 0x30; off < 0x130; off += 8) {
        unsigned long long a = *(unsigned long long *)(theirs + off);
        unsigned long long b2 = *(unsigned long long *)(ours + off);
        if (a != b2) {
            wsprintfA(q, "h: +%02X nt=%08x_%08x ours=%08x_%08x\r\n", off,
                      (unsigned)(a >> 32), (unsigned)a, (unsigned)(b2 >> 32), (unsigned)b2);
            lg(q);
        }
    }
    return TRUE;
}
