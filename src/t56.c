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
    unsigned char *b0 = (unsigned char *)base;
    HMODULE gm = GetModuleHandleA("pvk.dll");
    wsprintfA(q, "h: gmh=%p base=%p\r\n", (void*)gm, (void*)base); lg(q);
    /* is the base in the loader base-index tree?  LdrGetProcedureAddress looks
       the module up in that tree before it ever reads the export table. */
    unsigned char *peb;
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    unsigned char *ldr = *(unsigned char **)(peb + 0x18);
    void *root = *(void **)(ldr + 0x28);
    wsprintfA(q, "h: root=%p\r\n", root); lg(q);
    HMODULE ntm = GetModuleHandleA("ntdll.dll");
    typedef long (__stdcall *pLU)(void *, void *, int, void *);
    pLU lu = (pLU)GetProcAddress(ntm, "LdrFindEntryForAddress");
    if (lu) {
        struct { void *f, *b; } ent = { (void*)0xDEADBEEF, (void*)0xDEADBEEF };
        long st = lu((void*)base, (void**)&ent, 0, 0);
        wsprintfA(q, "h: LdrFindEntryForAddress st=%08x ent=%p\r\n", (unsigned)st, ent.f); lg(q);
    }
    return TRUE;
}
