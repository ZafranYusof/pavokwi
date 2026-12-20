#include <windows.h>
#include <string>
#include <regex>
#include <map>
#include <vector>
#include <thread>
#include <mutex>
#include <stdexcept>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
static std::mutex g_m; static int g_ctr;
struct Base { virtual ~Base() {} virtual int f() = 0; };
struct Der : Base { int f() override { return 42; } };
typedef HRESULT (WINAPI *pCreateInst)(const GUID *, const GUID *, void **);
extern "C" __declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[400];
    lg("s: start\r\n");
    std::vector<std::unique_ptr<Base>> vp; vp.push_back(std::make_unique<Der>());
    std::map<std::string, std::vector<int>> mp;
    for (int i = 0; i < 2000; i++) mp["k" + std::to_string(i % 50)].push_back(i);
    lg("s: map done\r\n");
    { char z[100]; wsprintfA(z, "s: poly=%d\r\n", vp[0]->f()); lg(z); }
    std::regex re(R"((\w+)-(\d+))"); std::smatch sm; std::string s = "abc-123";
    int regok = std::regex_match(s, sm, re) ? 1 : 0;
    wsprintfA(q, "s: regex=%d\r\n", regok); lg(q);
    std::vector<std::thread> th;
    for (int i = 0; i < 4; i++) th.emplace_back([]{ std::lock_guard<std::mutex> l(g_m); g_ctr++; });
    for (auto &t : th) t.join();
    wsprintfA(q, "s: threads=%d\r\n", g_ctr); lg(q);
    std::string what = "none";
    try { throw std::runtime_error("deep-" + std::to_string(7)); } catch (const std::exception &ex) { what = ex.what(); }
    wsprintfA(q, "s: exc='%s'\r\n", what.c_str()); lg(q);
    HMODULE mscoree = LoadLibraryA("mscoree.dll");
    wsprintfA(q, "s: mscoree=%p\r\n", (void*)mscoree); lg(q);
    pCreateInst ci = (pCreateInst)GetProcAddress(mscoree, "CLRCreateInstance");
    wsprintfA(q, "s: ci=%p\r\n", (void*)ci); lg(q);
    GUID clsidMetaHost = {0x9280188d,0x0e8e,0x4867,{0xb3,0x0c,0x7f,0xa8,0x38,0x84,0xe8,0xde}};
    GUID iidMetaHost = {0xd332db9e,0xb9b3,0x4125,{0x82,0x07,0xa1,0x48,0x84,0xf5,0x32,0x16}};
    void *mh = 0;
    lg("s: before CLRCreateInstance\r\n");
    HRESULT hr = ci(&clsidMetaHost, &iidMetaHost, &mh);
    wsprintfA(q, "s: CLRCreateInstance hr=%08x p=%p\r\n", (unsigned)hr, mh); lg(q);
    lg("s: end\r\n");
    return 1;
}
