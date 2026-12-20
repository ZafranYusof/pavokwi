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
    wsprintfA(q, "h: root=%p\r\n", root); lg(q);
    /* dump the first 3 levels of the tree: 8 qwords per node */
    unsigned char *stack[64]; int sp = 0;
    stack[sp++] = root;
    int seen = 0;
    while (sp > 0 && seen < 24) {
        unsigned char *n = stack[--sp];
        if (!n || seen++ > 24) continue;
        unsigned int *w = (unsigned int *)n;
        wsprintfA(q, "h: n=%p %08x%08x %08x%08x %08x%08x %08x%08x\r\n", n, w[1], w[0], w[3], w[2], w[5], w[4], w[7], w[6]); lg(q);
        unsigned long long a0 = *(unsigned long long *)n, a1 = *(unsigned long long *)(n + 8);
        if (a0 > 0x10000 && (a0 & 0xFFF) == 0) stack[sp++] = (unsigned char *)a0;
        if (a1 > 0x10000 && (a1 & 0xFFF) == 0) stack[sp++] = (unsigned char *)a1;
    }
    return TRUE;
}
