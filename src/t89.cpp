#include <windows.h>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
typedef HRESULT (WINAPI *pCreateInst)(const GUID *, const GUID *, void **);
extern "C" __declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[300];
    HMODULE mscoree = LoadLibraryA("mscoree.dll");
    wsprintfA(q, "c: mscoree=%p\r\n", (void*)mscoree); lg(q);
    if (!mscoree) return 0;
    pCreateInst ci = (pCreateInst)GetProcAddress(mscoree, "CLRCreateInstance");
    wsprintfA(q, "c: CLRCreateInstance=%p\r\n", (void*)ci); lg(q);
    if (!ci) return 0;
    GUID clsidMetaHost = {0x9280188d,0x0e8e,0x4867,{0xb3,0x0c,0x7f,0xa8,0x38,0x84,0xe8,0xde}};
    GUID iidMetaHost = {0xd332db9e,0xb9b3,0x4125,{0x82,0x07,0xa1,0x48,0x84,0xf5,0x32,0x16}};
    void *mh = 0;
    HRESULT hr = ci(&clsidMetaHost, &iidMetaHost, &mh);
    wsprintfA(q, "c: CLRCreateInstance hr=%08x p=%p\r\n", (unsigned)hr, mh); lg(q);
    return 1;
}
