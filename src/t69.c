#include <windows.h>
void *pvk_resolve(void *base, const char *name);
void *pvk_resolve_ord(void *base, unsigned ord);
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
__declspec(dllexport) int Alpha(void){return 0x1111;}
__declspec(dllexport) int Beta(void){return 0x2222;}
__declspec(dllexport) int Gamma(void){return 0x3333;}
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p){return TRUE;}
__declspec(dllexport) int PvkStart(void *base, void *exp_rva){
    char q[200];
    int ok = 0;
    const char *nm[3] = {"Alpha","Beta","Gamma"};
    int want[3] = {0x1111,0x2222,0x3333};
    for (int i = 0; i < 3; i++) {
        typedef int (__stdcall *fn)(void);
        fn f = (fn)pvk_resolve(base, nm[i]);
        int r = f ? f() : -1;
        wsprintfA(q, "mx: %s -> %p r=%x %s\r\n", nm[i], f, r, (r == want[i]) ? "OK" : "BAD"); lg(q);
        if (r == want[i]) ok++;
    }
    typedef int (__stdcall *fn)(void);
    fn g = (fn)pvk_resolve(base, "Nope");
    wsprintfA(q, "mx: Nope -> %p\r\n", g); lg(q);
    wsprintfA(q, "mx: ok=%d/3\r\n", ok); lg(q);
    return ok == 3;
}
