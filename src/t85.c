#include <windows.h>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
typedef NTSTATUS (WINAPI *pLFFA)(void *addr, void **entry);
static pLFFA g_orig;
static int g_hits;
static NTSTATUS WINAPI my_lffa(void *addr, void **entry)
{
    char q[200]; g_hits++;
    wsprintfA(q, "hk: LdrFindEntryForAddress called addr=%p\r\n", addr); lg(q);
    NTSTATUS st = g_orig(addr, entry);
    wsprintfA(q, "hk:   -> st=%08x entry=%p\r\n", (unsigned)st, entry ? *entry : 0); lg(q);
    return st;
}
static void hook(void *target, void *repl, void **orig)
{
    unsigned char *t = (unsigned char *)target; DWORD op;
    unsigned char jmp[12] = {0xFF,0x25,0,0,0,0};  /* jmp [rip+0] */
    *(void **)(jmp+6) = repl;
    *orig = (void *)(t + 14);  /* trampoline: 14-byte prologue copy is not done; call original past jmp */
    VirtualProtect(t, 14, PAGE_EXECUTE_READWRITE, &op);
    memcpy(t, jmp, 12);
    VirtualProtect(t, 14, op, &op);
}
__declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[300];
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    void *lffa = GetProcAddress(nt, "LdrFindEntryForAddress");
    wsprintfA(q, "hk: ntdll=%p lffa=%p\r\n", (void*)nt, lffa); lg(q);
    hook(lffa, my_lffa, (void**)&g_orig);
    /* now try GPA on our own handle */
    HMODULE self = GetModuleHandleA("pvk.dll");
    FARPROC f = GetProcAddress(self, "PvkStart");
    wsprintfA(q, "hk: self=%p GPA(PvkStart)=%p hits=%d\r\n", (void*)self, (void*)f, g_hits); lg(q);
    return g_hits;
}
