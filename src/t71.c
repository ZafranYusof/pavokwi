#include <windows.h>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
__declspec(dllexport) int PvkStart(void *base, void *exp_rva)
{
    char q[400];
    HMODULE h1 = 0;
    BOOL ok = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCSTR)base, &h1);
    wsprintfA(q, "si: GMHE(FROM_ADDRESS) ok=%d h=%p\r\n", ok, (void*)h1); lg(q);
    h1 = 0;
    ok = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR)PvkStart, &h1);
    wsprintfA(q, "si: GMHE(fn addr) ok=%d h=%p\r\n", ok, (void*)h1); lg(q);

    char path[MAX_PATH] = {0};
    DWORD n = GetModuleFileNameA((HMODULE)base, path, MAX_PATH);
    wsprintfA(q, "si: GetModuleFileName(own) n=%u '%s' err=%u\r\n", n, path, GetLastError()); lg(q);
    n = GetModuleFileNameA(NULL, path, MAX_PATH);
    wsprintfA(q, "si: GetModuleFileName(NULL) n=%u '%s'\r\n", n, path); lg(q);

    MEMORY_BASIC_INFORMATION mb;
    VirtualQuery(base, &mb, sizeof mb);
    wsprintfA(q, "si: VQ base alloc=%p type=%lx prot=%lx size=%zx\r\n", mb.AllocationBase, mb.Type, mb.Protect, mb.RegionSize); lg(q);

    HRESULT hr = CoInitializeEx(0, COINIT_APARTMENTTHREADED);
    wsprintfA(q, "si: CoInit hr=%08x\r\n", (unsigned)hr); lg(q);
    if (SUCCEEDED(hr)) CoUninitialize();

    OSVERSIONINFOEXA vi; vi.dwOSVersionInfoSize = sizeof vi;
    GetVersionExA((OSVERSIONINFOA*)&vi);
    wsprintfA(q, "si: ver %u.%u.%u\r\n", (unsigned)vi.dwMajorVersion, (unsigned)vi.dwMinorVersion, (unsigned)vi.dwBuildNumber); lg(q);

    /* RtlPcToFileHeader - depends on the IFT entry from the payload */
    typedef void *(__stdcall *pP2F)(void *, void **);
    pP2F p2f = (pP2F)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlPcToFileHeader");
    void *ib = 0;
    void *r = p2f ? p2f((void*)PvkStart, &ib) : 0;
    wsprintfA(q, "si: RtlPcToFileHeader r=%p base=%p want=%p\r\n", r, ib, base); lg(q);
    return 1;
}
