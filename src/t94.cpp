#include <windows.h>
#include <memory>
#include <vector>
#include <stdexcept>
#include <string>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
struct Base { virtual ~Base() {} virtual int f() = 0; };
struct Der : Base { int f() override { return 42; } };
extern "C" __declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[300];
    lg("u: start\r\n");
    std::vector<std::unique_ptr<Base>> v; v.push_back(std::make_unique<Der>());
    wsprintfA(q, "u: poly=%d\r\n", v[0]->f()); lg(q);
    lg("u: before throw\r\n");
    std::string what = "none";
    try { throw std::runtime_error("deep-" + std::to_string(7)); } catch (const std::exception &ex) { what = ex.what(); }
    wsprintfA(q, "u: exc='%s'\r\n", what.c_str()); lg(q);
    lg("u: end\r\n");
    return 1;
}
