#include <windows.h>
#include <string>
#include <vector>
#include <map>
#include <memory>
#include <thread>
#include <mutex>
#include <regex>
#include <sstream>
#include <exception>
#include <stdexcept>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
struct Base { virtual ~Base() {} virtual int f() = 0; };
struct Der : Base { int f() override { return 42; } };
static std::mutex g_m; static int g_ctr;
extern "C" __declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[400];
    lg("t87: start\r\n");
    /* heavy STL */
    std::map<std::string, std::vector<int>> mp;
    for (int i = 0; i < 2000; i++) mp["k" + std::to_string(i % 50)].push_back(i);
    lg("t87: before regex\r\n");
    std::regex re(R"((\w+)-(\d+))");
    std::smatch sm; std::string s = "abc-123";
    int regok = std::regex_match(s, sm, re) ? 1 : 0;
    /* polymorphic + shared_ptr */
    std::vector<std::unique_ptr<Base>> v; v.push_back(std::make_unique<Der>());
    int poly = v[0]->f();
    lg("t87: before threads\r\n");
    /* threads sharing state */
    std::vector<std::thread> th;
    for (int i = 0; i < 4; i++) th.emplace_back([]{ std::lock_guard<std::mutex> l(g_m); g_ctr++; });
    for (auto &t : th) t.join();
    lg("t87: before exc\r\n");
    /* exception with a std::string message */
    std::string what = "none";
    try { throw std::runtime_error("deep-" + std::to_string(7)); } catch (const std::exception &ex) { what = ex.what(); }
    wsprintfA(q, "hz: map=%zu regex=%d poly=%d threads=%d exc='%s'\r\n", mp.size(), regok, poly, g_ctr, what.c_str()); lg(q);
    /* CLR host: load the runtime and create an app domain */
    lg("t87: before CLR\r\n");
    HRESULT hr;
    typedef HRESULT (WINAPI *pCreateInst)(REFCLSID, REFIID, LPVOID*);
    typedef HRESULT (WINAPI *pRuntimeHost)(LPVOID, REFCLSID, REFIID, LPVOID*);
    typedef HRESULT (WINAPI *pStart)(LPVOID);
    typedef HRESULT (WINAPI *pCreateDomain)(LPVOID, LPCWSTR, LPVOID, DWORD, LPVOID*);
    HMODULE mscoree = LoadLibraryA("mscoree.dll");
    wsprintfA(q, "hz: mscoree=%p\r\n", (void*)mscoree); lg(q);
    if (mscoree) {
        pCreateInst ci = (pCreateInst)GetProcAddress(mscoree, "CorBindToRuntimeEx");
        if (!ci) ci = (pCreateInst)GetProcAddress(mscoree, "CLRCreateInstance");
        void *pMetaHost = 0, *pRuntimeInfo = 0, *pHost = 0;
        if (ci) {
            CLSID clsidMetaHost = {0x9280188d,0x0e8e,0x4867,{0xb3,0x0c,0x7f,0xa8,0x38,0x84,0xe8,0xde}};
            IID iidMetaHost = {0xd332db9e,0xb9b3,0x4125,{0x82,0x07,0xa1,0x48,0x84,0xf5,0x32,0x16}};
            hr = ci(clsidMetaHost, iidMetaHost, &pMetaHost);
            wsprintfA(q, "hz: CLRCreateInstance hr=%08x p=%p\r\n", (unsigned)hr, pMetaHost); lg(q);
        }
    }
    return 1;
}
