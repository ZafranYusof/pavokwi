#include <windows.h>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
void *pvk_resolve(void *base, const char *name);
void *pvk_resolve_ord(void *base, unsigned ord);
__declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[300];
    /* forwarded export: kernel32!HeapAlloc -> api-ms-win-core-heap... -> ntdll!RtlAllocateHeap */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    void *fwd = pvk_resolve(k32, "HeapAlloc");
    void *real = (void *)HeapAlloc;
    wsprintfA(q, "fw: pvk_resolve(k32,HeapAlloc)=%p real=%p match=%d\r\n", fwd, real, fwd == real); lg(q);
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (kb) {
        void *f2 = pvk_resolve(kb, "Sleep");
        wsprintfA(q, "fw: pvk_resolve(kb,Sleep)=%p real=%p\r\n", f2, (void*)Sleep); lg(q);
    }
    void *own = pvk_resolve(base, "PvkStart");
    void *crt = pvk_resolve(GetModuleHandleA("msvcrt.dll"), "malloc");
    void *ucrt = pvk_resolve(GetModuleHandleA("ucrtbase.dll"), "malloc");
    wsprintfA(q, "fw: msvcrt malloc=%p ucrt malloc=%p real=%p\r\n", crt, ucrt, (void*)malloc); lg(q);
    wsprintfA(q, "fw: own=%p\r\n", own); lg(q);
    return (fwd == real) && (own != 0);
}
