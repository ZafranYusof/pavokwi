#include <windows.h>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
static int seh_filter(unsigned code) { char q[120]; wsprintfA(q, "seh: filter code=%08x\r\n", code); lg(q); return EXCEPTION_EXECUTE_HANDLER; }
static volatile int z = 0;
__declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[200];
    int caught = 0;
    __try { z = 5 / z; lg("seh: no exception?\r\n"); }
    __except (seh_filter(GetExceptionCode())) { caught = 1; lg("seh: handled\r\n"); }
    wsprintfA(q, "seh: caught=%d code-after=%08x\r\n", caught, GetExceptionCode()); lg(q);
    /* raise an exception explicitly */
    int c2 = 0;
    __try { RaiseException(0xE0001234, 0, 0, 0); }
    __except (1) { c2 = 1; }
    wsprintfA(q, "seh: raised caught=%d\r\n", c2); lg(q);
    return caught && c2;
}
