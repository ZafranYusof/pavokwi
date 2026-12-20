#include <windows.h>
static void lg(const char *fmt, ...)
{
    char b[400]; va_list a; va_start(a, fmt); int n = wvsprintfA(b, fmt, a); va_end(a);
    if (n <= 0) return;
    b[n] = 13; b[n + 1] = 10;
    HANDLE f = CreateFileA("C:\\tmp\\pavokwi\\rev2.txt", FILE_APPEND_DATA, FILE_SHARE_READ, 0, OPEN_ALWAYS, 0, 0);
    if (f != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(f, b, n + 2, &w, 0); CloseHandle(f); }
}
__declspec(dllexport) int Second(void) { return 7; }
__declspec(dllexport) int PvkStart(void *base, void *e)
{
    /* through the IAT - the shim should answer for our own module */
    FARPROC via_iat = GetProcAddress((HMODULE)base, "Second");
    FARPROC via_iat2 = GetProcAddress((HMODULE)base, "PvkStart");
    FARPROC k32_iat = GetProcAddress(GetModuleHandleA("kernel32.dll"), "CreateFileA");
    HMODULE self_iat = 0;
    BOOL ok = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCSTR)&Second, &self_iat);
    /* through a function pointer obtained dynamically - bypasses the IAT shim */
    FARPROC (WINAPI *dyn_gpa)(HMODULE, LPCSTR) = (FARPROC (WINAPI *)(HMODULE, LPCSTR))k32_iat;
    FARPROC via_dyn = 0;
    {
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        typedef FARPROC (WINAPI *pG)(HMODULE, LPCSTR);
        pG gg = (pG)GetProcAddress(k32, "GetProcAddress");
        via_dyn = gg((HMODULE)base, "Second");
    }
    lg("z: iat_Second=%p iat_PvkStart=%p iat_k32_CreateFile=%p", (void*)via_iat, (void*)via_iat2, (void*)k32_iat);
    lg("z: iat_gmhe_ok=%d self=%p base=%p", ok, (void*)self_iat, base);
    /* after the kernel32 hook this must resolve too, from any module */
    lg("z: dyn_gpa_Second_resolved=%d", via_dyn != 0);
    if (via_dyn) lg("z: dyn_gpa_Second_correct=%d", (void*)via_dyn == (void*)via_iat);
    return 1;
}
