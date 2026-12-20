#include <windows.h>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
__declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[300];
    unsigned char *nt = (unsigned char *)GetModuleHandleA("ntdll.dll");
    void **t = (void **)(nt + 0x1d7480);
    wsprintfA(q, "rb: Root=%p Min=%p Max=%p\r\n", t[0], t[1], t[2]); lg(q);
    for (int i = 0; i < 3; i++) {
        unsigned char *n = (unsigned char *)t[i];
        if (!n) continue;
        void *dll = *(void **)(n - 0x98);
        wsprintfA(q, "rb: [%d] %p dll=%p L=%p R=%p\r\n", i, n, dll, *(void**)n, *(void**)(n+8)); lg(q);
    }
    return 1;
}
