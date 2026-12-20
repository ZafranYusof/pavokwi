#include <winsock2.h>
#include <windows.h>
static void lg(const char *s)
{
    HANDLE f = CreateFileA("C:\\tmp\\pavokwi\\rev2.txt", FILE_APPEND_DATA, FILE_SHARE_READ, 0, OPEN_ALWAYS, 0, 0);
    if (f != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(f, s, lstrlenA(s), &w, 0); CloseHandle(f); }
}
__declspec(dllexport) BOOL WINAPI PvkStart(void *base, void *er)
{
    (void)base; (void)er;
    lg("h: masuk\r\n");
    char q[300];
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef long (__stdcall *pGPA)(void *, void *, unsigned short, void **);
    pGPA gpa = (pGPA)GetProcAddress(nt, "LdrGetProcedureAddress");
    struct { unsigned short L, M; char *B; } a1 = { 11, 12, "GetTickCount" };
    void *o = 0;
    long st = gpa(k32, &a1, 0, &o);
    wsprintfA(q, "h: k32 GetTickCount st=%08x o=%p\r\n", (unsigned)st, o); lg(q);
    HMODULE gm = GetModuleHandleA("pvk.dll");
    struct { unsigned short L, M; char *B; } a2 = { 8, 9, "PvkStart" };
    o = 0; st = gpa(gm, &a2, 0, &o);
    wsprintfA(q, "h: pvk PvkStart st=%08x o=%p\r\n", (unsigned)st, o); lg(q);
    o = 0; st = gpa(gm, 0, 1, &o);   /* ordinal 1 */
    wsprintfA(q, "h: pvk ord1 st=%08x o=%p\r\n", (unsigned)st, o); lg(q);
    wsprintfA(q, "h: GetProcAddress(k32,GetTickCount)=%p\r\n", GetProcAddress(k32, "GetTickCount")); lg(q);
    return TRUE;
}
