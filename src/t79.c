#include <windows.h>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
typedef HRESULT (WINAPI *pInit)(LPCWSTR, void **);
typedef HRESULT (WINAPI *pScanStr)(void *, LPCWSTR, LPCWSTR, void *, int *);
__declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[200];
    HMODULE a = LoadLibraryA("amsi.dll");
    pInit init = (pInit)GetProcAddress(a, "AmsiInitialize");
    pScanStr scans = (pScanStr)GetProcAddress(a, "AmsiScanString");
    lg("am2: got procs\r\n");
    void *ctx = 0;
    HRESULT hr = init(L"pavokwi", &ctx);
    wsprintfA(q, "am2: init hr=%08x ctx=%p\r\n", (unsigned)hr, ctx); lg(q);
    if (FAILED(hr)) return 0;
    int res = -1;
    hr = scans(ctx, L"Invoke-Mimikatz -DumpCreds", L"t", 0, &res);
    wsprintfA(q, "am2: scan hr=%08x res=%d\r\n", (unsigned)hr, res); lg(q);
    return 1;
}
