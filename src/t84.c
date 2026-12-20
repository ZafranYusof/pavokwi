#include <windows.h>
#include <shlobj.h>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
__declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[300]; int ok = 0;
    HRESULT hr = CoInitializeEx(0, COINIT_APARTMENTTHREADED);
    wsprintfA(q, "cm: CoInit hr=%08x\r\n", (unsigned)hr); lg(q);
    IShellLinkA *lnk = 0;
    hr = CoCreateInstance(&CLSID_ShellLink, 0, CLSCTX_INPROC_SERVER, &IID_IShellLinkA, (void**)&lnk);
    wsprintfA(q, "cm: CoCreate IShellLink hr=%08x p=%p\r\n", (unsigned)hr, (void*)lnk); lg(q);
    if (lnk) {
        lnk->lpVtbl->SetPath(lnk, "C:\\Windows\\System32\\notepad.exe");
        char got[MAX_PATH] = {0};
        lnk->lpVtbl->GetPath(lnk, got, MAX_PATH, 0, 0);
        wsprintfA(q, "cm: GetPath='%s'\r\n", got); lg(q);
        ok += (lstrcmpiA(got, "C:\\Windows\\System32\\notepad.exe") == 0);
        lnk->lpVtbl->Release(lnk);
    }
    /* shell folder - exercises many COM objects at once */
    IShellFolder *sf = 0;
    hr = SHGetDesktopFolder(&sf);
    wsprintfA(q, "cm: SHGetDesktopFolder hr=%08x p=%p\r\n", (unsigned)hr, (void*)sf); lg(q);
    if (sf) { ok++; sf->lpVtbl->Release(sf); }
    CoUninitialize();
    wsprintfA(q, "cm: ok=%d\r\n", ok); lg(q);
    return ok;
}
