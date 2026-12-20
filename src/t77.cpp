#include <windows.h>
#include <stdexcept>
#include <string>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
struct Guard { const char *n; Guard(const char *x):n(x){} ~Guard(){ lg("cw: dtor ran\r\n"); } };
static int deep(int n) { if (n == 0) throw std::runtime_error("bottom"); Guard g("deep"); return deep(n-1) + 1; }
static LONG CALLBACK veh(EXCEPTION_POINTERS *p) {
    if (p->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) { lg("cw: veh saw AV\r\n"); return EXCEPTION_EXECUTE_HANDLER; }
    return EXCEPTION_CONTINUE_SEARCH;
}
extern "C" __declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[300]; int ok = 0;
    try { deep(6); } catch (std::exception &ex) { wsprintfA(q, "cw: caught '%s'\r\n", ex.what()); lg(q); ok++; }
    /* access violation caught by a vectored handler - needs registered unwind/pdata? */
    {
        PVOID h = AddVectoredExceptionHandler(1, veh);
        volatile int *p = (int *)0;
        *p = 1;
        RemoveVectoredExceptionHandler(h);
    }
    wsprintfA(q, "cw: ok=%d\r\n", ok); lg(q);
    return ok;
}
