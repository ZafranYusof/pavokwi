#include <windows.h>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
__declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[300];
    unsigned char *nt = (unsigned char *)GetModuleHandleA("ntdll.dll");
    unsigned char *root = *(unsigned char **)(nt + 0x1d7480);
    unsigned char *nodes[4] = { root, *(unsigned char**)root, *(unsigned char**)(root+8), 0 };
    for (int i = 0; i < 3; i++) {
        unsigned char *n = nodes[i];
        if (!n) continue;
        wsprintfA(q, "nd%d @%p\r\n", i, n); lg(q);
        for (int o = 0; o < 0x40; o += 8)
            { wsprintfA(q, "  +%02x %p\r\n", o, *(void **)(n + o)); lg(q); }
        wsprintfA(q, "  base(-0x98) %p  hdr(-0xC8) %p\r\n", *(void**)(n-0x98), *(void**)(n-0xC8)); lg(q);
    }
    return 1;
}
