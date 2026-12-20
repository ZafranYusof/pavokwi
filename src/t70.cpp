#include <windows.h>
#include <vector>
#include <string>
#include <stdexcept>
#include <thread>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
static volatile int tls_ran = 0;
static void NTAPI tls_cb(PVOID, DWORD reason, PVOID) { if (reason == DLL_PROCESS_ATTACH) tls_ran = 1; }
#pragma comment(linker, "/INCLUDE:_tls_used")
static int g_tlsvar = 5;
struct big_t { char pad[2*1024*1024]; };
static big_t g_big;   /* 2MB .bss */
static int fib(int n) { return n < 2 ? n : fib(n-1) + fib(n-2); }
static std::string shout(const std::string &s) { if (s.empty()) throw std::runtime_error("empty"); return s + "!"; }
extern "C" __declspec(dllexport) int PvkStart(void *base, void *exp_rva)
{
    char q[300];
    int ok = 0;
    try {
        std::vector<int> v; for (int i = 0; i < 10000; i++) v.push_back(i);
        std::string r = shout("cpp");
        wsprintfA(q, "st: vec=%d str=%s fib(20)=%d tlsvar=%d\r\n", (int)v.size(), r.c_str(), fib(20), g_tlsvar); lg(q);
        if (v.size() == 10000 && r == "cpp!" && fib(20) == 6765) ok++;
    } catch (...) { lg("st: exception leaked\r\n"); }
    try { shout(""); } catch (std::exception &e) { wsprintfA(q, "st: caught '%s'\r\n", e.what()); lg(q); ok++; }
    g_big.pad[100] = 1; wsprintfA(q, "st: big[100]=%d\r\n", g_big.pad[100]); lg(q);
    lg("st: pre-thread\r\n");
    HANDLE t = CreateThread(0, 0, [](LPVOID p) -> DWORD { *(int*)p = 1; return 0; }, &ok, 0, 0);
    lg("st: post-thread\r\n");
    if (t) { WaitForSingleObject(t, 3000); CloseHandle(t); }
    lg("st: thread joined\r\n");
    lg("st: pre-load\r\n");
    HMODULE w = LoadLibraryA("winhttp.dll");
    lg("st: post-load\r\n");
    wsprintfA(q, "st: load winhttp=%p proc=%p\r\n", (void*)w, w ? (void*)GetProcAddress(w, "WinHttpOpen") : 0); lg(q);
    if (w) ok++;
    wsprintfA(q, "st: tls_ran=%d ok=%d\r\n", tls_ran, ok); lg(q);
    return ok >= 3;
}
