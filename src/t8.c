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
    /* dump flags of a live entry vs ours via PEB walk */
    typedef struct { USHORT L, M; WCHAR *B; } US;
    typedef struct E { struct E *f1,*b1,*f2,*b2,*f3,*b3; void *base; void *ep; unsigned s; } E;
    typedef struct { char pad[0x20]; E *first; } LDR;
    unsigned char *peb;
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
    LDR *ldr = *(LDR **)(peb + 0x18);
    E *x = ldr->first;
    int n = 0;
    while (x && n < 3) {
        char q[160];
        unsigned fl = *(unsigned *)((unsigned char*)x + 0x68);
        US *nm = (US *)((unsigned char*)x + 0x58);
        wsprintfA(q, "e%d flags=%08x len=%u\r\n", n, fl, nm->L);
        lg(q);
        x = x->f1; n++;
    }
    return TRUE;
}
