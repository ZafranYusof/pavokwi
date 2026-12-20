#include <windows.h>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
__declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[400]; int ok = 0;
    /* 1. LoadLibrary chain after our splice */
    const char *mods[] = {"winhttp.dll","crypt32.dll","shell32.dll","userenv.dll","amsi.dll","dbghelp.dll"};
    for (int i = 0; i < 6; i++) { HMODULE h = LoadLibraryA(mods[i]); wsprintfA(q, "hd: load %s = %p\r\n", mods[i], (void*)h); lg(q); if (h) ok++; }
    /* 2. CreateProcess a real exe */
    STARTUPINFOA si = {0}; si.cb = sizeof si; PROCESS_INFORMATION pi = {0};
    char cmd[MAX_PATH] = "C:\\Windows\\System32\\cmd.exe /c exit 7";
    BOOL cp = CreateProcessA(0, cmd, 0, 0, FALSE, 0, 0, 0, &si, &pi);
    wsprintfA(q, "hd: CreateProcess=%d\r\n", cp); lg(q);
    if (cp) { WaitForSingleObject(pi.hProcess, 5000); DWORD ec = 0; GetExitCodeProcess(pi.hProcess, &ec);
        wsprintfA(q, "hd: child exit=%lu (want 7)\r\n", ec); lg(q); ok += (ec == 7); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
    /* 3. Heap + file IO */
    void *hp = HeapAlloc(GetProcessHeap(), 0, 1<<20);
    wsprintfA(q, "hd: heap=%p\r\n", hp); lg(q); if (hp) { HeapFree(GetProcessHeap(), 0, hp); ok++; }
    HANDLE f = CreateFileA("C:\\tmp\\pavokwi\\hd.txt", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    if (f != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(f, "io ok", 5, &w, 0); CloseHandle(f); ok++; }
    /* 4. Registry */
    HKEY k; if (RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\pvkTest", 0, 0, 0, KEY_WRITE, 0, &k, 0) == 0) { RegSetValueExA(k, "x", 0, REG_SZ, (BYTE*)"1", 2); RegCloseKey(k); ok++; }
    wsprintfA(q, "hd: total ok=%d\r\n", ok); lg(q);
    return ok;
}
