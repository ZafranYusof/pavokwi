#include <windows.h>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
__declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[300]; int ok = 0;
    for (int i = 0; i < 20; i++) {
        HMODULE h = LoadLibraryA("version.dll");
        if (!h) { lg("ul: load fail\r\n"); break; }
        FARPROC f = GetProcAddress(h, "GetFileVersionInfoSizeA");
        if (!f) { lg("ul: gpa fail\r\n"); }
        if (!FreeLibrary(h)) { lg("ul: free fail\r\n"); }
        if (i % 5 == 0) { wsprintfA(q, "ul: round %d ok h=%p f=%p\r\n", i, (void*)h, (void*)f); lg(q); }
        ok++;
    }
    /* unload+reload a bigger one */
    HMODULE w = LoadLibraryA("winhttp.dll"); FreeLibrary(w);
    HMODULE w2 = LoadLibraryA("winhttp.dll");
    wsprintfA(q, "ul: reload winhttp %p -> %p same=%d\r\n", (void*)w, (void*)w2, w == w2); lg(q);
    wsprintfA(q, "ul: rounds=%d\r\n", ok); lg(q);
    return ok == 20;
}
