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
    unsigned char *nt = (unsigned char *)GetModuleHandleA("ntdll.dll");
    unsigned char *root = *(unsigned char **)(nt + 0x1d7480);
    unsigned int flag = *(unsigned int *)(nt + 0x1d7488);
    wsprintfA(q, "h: root=%p flag=%08x\r\n", root, flag); lg(q);
    /* kernel32 node */
    unsigned char *peb; __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    unsigned char *cur = *(unsigned char **)(ldr + 0x10);
    void *k32 = GetModuleHandleA("kernel32.dll");
    unsigned char *k32e = 0;
    for (int k = 0; k < 80; k++) {
        if (*(void **)(cur + 0x30) == k32) { k32e = cur; break; }
        cur = *(unsigned char **)cur;
        if ((void*)cur == (void*)ldr) break;
    }
    unsigned char *knode = k32e ? k32e + 0xC8 : 0;
    if (knode) {
        unsigned int *w = (unsigned int *)knode;
        wsprintfA(q, "h: knode=%p h=0x%08x lo=%08x hi=%08x\r\n", knode, 0, w[0], w[1]); lg(q);
        wsprintfA(q, "h: knode+08 lo=%08x hi=%08x +10 lo=%08x hi=%08x\r\n", w[2], w[3], w[4], w[5]); lg(q);
        wsprintfA(q, "h: knode+18 lo=%08x hi=%08x +20 lo=%08x hi=%08x\r\n", w[6], w[7], w[8], w[9]); lg(q);
    }
    /* walk with XOR decode: child = stored ^ node */
    int found = 0, cnt = 0;
    unsigned char *stk[512]; int sp = 0;
    stk[sp++] = root;
    while (sp > 0 && cnt < 400) {
        unsigned char *n = stk[--sp];
        cnt++;
        if (n == knode) { found = 1; }
        unsigned long long L = *(unsigned long long *)n;
        unsigned long long R = *(unsigned long long *)(n + 8);
        unsigned long long pn = (unsigned long long)n;
        if (flag & 1) { L ^= pn; R ^= pn; }
        if ((L >> 40) == 0) L = 0;
        if ((R >> 40) == 0) R = 0;
        if (L) stk[sp++] = (unsigned char *)L;
        if (R) stk[sp++] = (unsigned char *)R;
        if (sp > 500) break;
    }
    wsprintfA(q, "h: xorwalk cnt=%d k32node_found=%d sp=%d\r\n", cnt, found, sp); lg(q);
    return TRUE;
}
