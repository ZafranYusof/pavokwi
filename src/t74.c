#include <windows.h>
const volatile unsigned char g_pad[524288] = {1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1};
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
__declspec(dllexport) int PvkStart(void *base, void *e){
    char q[200]; unsigned long sum = 0;
    for (int i = 0; i < sizeof(g_pad); i++) sum += g_pad[i];
    wsprintfA(q, "lg: padsum=%lu\r\n", sum); lg(q);
    return 1;
}
