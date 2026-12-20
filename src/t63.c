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
    void *root = *(void **)(nt + 0x1d7480);
    void **anchor = (void **)(nt + 0x1d7480);
    wsprintfA(q, "h: root=%p anchor=%p\r\n", root, anchor); lg(q);
    /* dump node that has DllBase==base (0x60710000): search the tree */
    unsigned char *peb; __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    unsigned char *cur = *(unsigned char **)(ldr + 0x10);
    unsigned char *ourse = 0;
    for (int k = 0; k < 120; k++) {
        if (*(void **)(cur + 0x30) == (void*)base) { ourse = cur; break; }
        cur = *(unsigned char **)cur;
        if ((void*)cur == (void*)ldr) break;
    }
    wsprintfA(q, "h: ourse=%p\r\n", ourse); lg(q);
    if (ourse) {
        unsigned char *nd = ourse + 0xC8;
        wsprintfA(q, "h: node=%p L=%p R=%p dllbase=%p\r\n", nd,
            *(void**)nd, *(void**)(nd+8), *(void**)(nd+0x18)); lg(q);
        /* compare k32 node */
    }
    typedef long (__stdcall *pGPA)(void *, void *, unsigned short, void **);
    pGPA gpa = (pGPA)GetProcAddress(nt, "LdrFindEntryForAddress");
    struct { void *f, *b; } ent = {0,0};
    long st = gpa ? gpa((void*)base, &ent, 0, 0) : -999;
    wsprintfA(q, "h: LdrFindEntryForAddress(ntdll) st=%08x ent=%p\r\n", (unsigned)st, ent.f); lg(q);
    ent.f = 0;
    st = gpa ? gpa((void*)GetModuleHandleA("kernel32.dll"), &ent, 0, 0) : -999;
    wsprintfA(q, "h: LdrFindEntryForAddress(k32) st=%08x ent=%p\r\n", (unsigned)st, ent.f); lg(q);
    return TRUE;
}
