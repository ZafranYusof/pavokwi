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
    unsigned long long flag = *(unsigned long long *)(nt + 0x1d7488);
    wsprintfA(q, "h: root=%p flag=%llx\r\n", root, flag); lg(q);
    /* k32 entry + its node */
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
    if (k32e) {
        unsigned char *nd = k32e + 0xC8;
        unsigned long long *w = (unsigned long long *)nd;
        wsprintfA(q, "h: k32node=%p %llx %llx %llx %llx %llx\r\n", nd, w[0], w[1], w[2], w[3], w[4]); lg(q);
        wsprintfA(q, "h: k32 node+0x20=%llx +0x28=%llx\r\n", w[4], w[5]); lg(q);
    }
    /* walk tree looking for our base */
    int found = 0, cnt = 0;
    unsigned char *stk[256]; int sp = 0;
    if (root && !(flag & 1)) stk[sp++] = root;
    while (sp > 0 && cnt < 300) {
        unsigned char *n = stk[--sp];
        cnt++;
        unsigned char *e = n - 0xC8;
        void *bs = *(void **)(e + 0x30);
        if (bs == base) { found = 1; wsprintfA(q, "h: FOUND node=%p at walk %d\r\n", n, cnt); lg(q); break; }
        void *L = *(void **)n, *R = *(void **)(n + 8);
        if (L) stk[sp++] = (unsigned char *)L;
        if (R) stk[sp++] = (unsigned char *)R;
    }
    wsprintfA(q, "h: walk cnt=%d found=%d sp=%d\r\n", cnt, found, sp); lg(q);
    HMODULE gm = GetModuleHandleA("pvk.dll");
    typedef long (__stdcall *pGPA)(void *, void *, unsigned short, void **);
    pGPA gpa = (pGPA)GetProcAddress(nt, "LdrFindEntryForAddress");
    struct { void *f, *b; } ent = {0,0};
    long st = gpa ? gpa((void*)base, &ent, 0, 0) : -999;
    wsprintfA(q, "h: FindEntryForAddress st=%08x ent=%p\r\n", (unsigned)st, ent.f); lg(q);
    return TRUE;
}
