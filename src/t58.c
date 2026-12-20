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
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    unsigned char *root = *(unsigned char **)(ldr + 0x28);
    unsigned int *w = (unsigned int *)root;
    for (int k = 0; k < 8; k++) {
        wsprintfA(q, "h: root+%02x %08x%08x\r\n", k*8, w[k*2+1], w[k*2]); lg(q);
    }
    unsigned long long p1 = *(unsigned long long *)root;
    unsigned long long p2 = *(unsigned long long *)(root + 8);
    wsprintfA(q, "h: p1=%p p2=%p\r\n", (void*)p1, (void*)p2); lg(q);
    if (p1) {
        unsigned int *u = (unsigned int *)p1;
        for (int k = 0; k < 6; k++) { wsprintfA(q, "h: p1+%02x %08x%08x\r\n", k*8, u[k*2+1], u[k*2]); lg(q); }
    }
    if (p2) {
        unsigned int *u = (unsigned int *)p2;
        for (int k = 0; k < 6; k++) { wsprintfA(q, "h: p2+%02x %08x%08x\r\n", k*8, u[k*2+1], u[k*2]); lg(q); }
    }
    return TRUE;
}
