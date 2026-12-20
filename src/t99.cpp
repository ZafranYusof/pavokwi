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
    /* heavy STL */
    std::map<std::string, std::vector<int>> mp;
    for (int i = 0; i < 2000; i++) mp["k" + std::to_string(i % 50)].push_back(i);
    std::regex re(R"((\w+)-(\d+))");
    std::smatch sm; std::string s = "abc-123";
    int regok = std::regex_match(s, sm, re) ? 1 : 0;
    /* polymorphic + shared_ptr */
    std::vector<std::unique_ptr<Base>> v; v.push_back(std::make_unique<Der>());
    int poly = v[0]->f();
    /* threads sharing state */
    std::vector<std::thread> th;
    for (int i = 0; i < 4; i++) th.emplace_back([]{ std::lock_guard<std::mutex> l(g_m); g_ctr++; });
    for (auto &t : th) t.join();
    /* exception with a std::string message */
    std::string what = "none";
    try { throw std::runtime_error("deep-" + std::to_string(7)); } catch (const std::exception &ex) { what = ex.what(); }
    wsprintfA(q, "hz: map=%d regex=%d poly=%d threads=%d exc='%s'\r\n", (int)mp.size(), regok, poly, g_ctr, what.c_str()); lg(q);
    lg("t87: STL section complete, CLR skipped\r\n");
    return 1;
}
