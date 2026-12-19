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
    /* scan the whole heap for the bucket array: look for a run of 32 slots
       whose values are all heap pointers (the table), around 0x7154BFF750 */
    unsigned char *tbl = (unsigned char *)0x7154BFF750 - 18*16;
    wsprintfA(q, "h: k32 hl=%p other=%p tbl_guess=%p\r\n", hl, other, tbl); lg(q);
    /* print 32 slots from tbl_guess */
    for (int z = 0; z < 32; z++) {
        unsigned char *v = *(unsigned char **)(tbl + z*16);
        wsprintfA(q, "h: b%02d %p\r\n", z, v);
        lg(q);
    }
    return TRUE;
}
