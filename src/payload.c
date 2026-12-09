#include <windows.h>
__declspec(dllimport) void logmsg(const char *f, ...);

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID x)
{
    (void)h; (void)x;
    if (r != DLL_PROCESS_ATTACH) return TRUE;

    logmsg("[P] payload running reflectively");
    char path[MAX_PATH] = {0};
    HMODULE mod = 0;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       (LPCSTR)&DllMain, &mod);
    logmsg("[P] image base %p", mod);
    GetModuleFileNameA(mod, path, MAX_PATH);
    logmsg("[P] module file: %s", path[0] ? path : "(none - memory only)");
    logmsg("[P] header at base: %02x %02x  (0x00 = wiped)", *(unsigned char*)mod, *((unsigned char*)mod+1));
    logmsg("[P] payload OK");
    return TRUE;
}
