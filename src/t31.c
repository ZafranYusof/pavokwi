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
    /* scan the whole ntdll image for a pointer to hl */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    unsigned char *b0 = (unsigned char *)nt;
    unsigned int pe = *(unsigned int *)(b0 + 0x3C);
    unsigned int sz = *(unsigned int *)(b0 + pe + 0x50);   /* SizeOfImage */
    wsprintfA(q, "h: ntdll %p size %x hl %p\r\n", b0, sz, hl); lg(q);
    int found = 0;
    for (unsigned char *p = b0; p < b0 + sz; p += 8) {
        if (*(unsigned char **)p == hl) {
            wsprintfA(q, "h: slot %p off=%x\r\n", p, (unsigned)(p - b0));
            lg(q);
            if (++found > 3) break;
        }
    }
    if (!found) lg("h: tiada dalam ntdll\r\n");
    return TRUE;
}
