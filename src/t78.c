#include <windows.h>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
typedef HRESULT (WINAPI *pAmsiInitialize)(LPCWSTR, void **);
typedef HRESULT (WINAPI *pAmsiScanBuffer)(void *, PVOID, ULONG, LPCWSTR, void *, int *);
typedef HRESULT (WINAPI *pAmsiScanString)(void *, LPCWSTR, LPCWSTR, void *, int *);
typedef void (WINAPI *pAmsiUninitialize)(void *);
__declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[300];
    HMODULE a = LoadLibraryA("amsi.dll");
    wsprintfA(q, "am: amsi.dll=%p\r\n", (void*)a); lg(q);
    if (!a) { lg("am: no amsi\r\n"); return 0; }
    pAmsiInitialize init = (pAmsiInitialize)GetProcAddress(a, "AmsiInitialize");
    pAmsiScanBuffer scan = (pAmsiScanBuffer)GetProcAddress(a, "AmsiScanBuffer");
    pAmsiScanString scans = (pAmsiScanString)GetProcAddress(a, "AmsiScanString");
    pAmsiUninitialize uninit = (pAmsiUninitialize)GetProcAddress(a, "AmsiUninitialize");
    void *ctx = 0;
    if (!init || !scans || !uninit) { wsprintfA(q, "am: missing init=%p scan=%p uninit=%p\r\n", init, scans, uninit); lg(q); return 0; }
    lg("am: calling init\r\n");
    HRESULT hr = init(L"pavokwi", &ctx);
    lg("am: init returned\r\n");
    wsprintfA(q, "am: init hr=%08x ctx=%p\r\n", (unsigned)hr, ctx); lg(q);
    int res = -1;
    /* classic test string: definitely flagged */
    lg("am: calling scanstring\r\n");
    hr = scans(ctx, L"Invoke-Mimikatz -DumpCreds", L"t", 0, &res);
    wsprintfA(q, "am: scanstring(mimikatz) hr=%08x res=%d\r\n", (unsigned)hr, res); lg(q);
    res = -1;
    hr = scans(ctx, L"Write-Host hello world", L"t", 0, &res);
    wsprintfA(q, "am: scanstring(benign) hr=%08x res=%d\r\n", (unsigned)hr, res); lg(q);
    /* scan our own mapped image bytes */
    unsigned char hdr[0x400]; for (int i = 0; i < 0x400; i++) hdr[i] = ((unsigned char*)base)[i];
    res = -1;
    hr = scan(ctx, hdr, 0x400, L"pav", 0, &res);
    wsprintfA(q, "am: scanbuffer(own hdr) hr=%08x res=%d\r\n", (unsigned)hr, res); lg(q);
    uninit(ctx);
    return 1;
}
