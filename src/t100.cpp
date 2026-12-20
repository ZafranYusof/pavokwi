#include <windows.h>
#include <string>
#include <map>
#include <vector>
#include <regex>
#include <thread>
#include <mutex>
#include <stdexcept>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
typedef HRESULT (WINAPI *pCorBind)(LPCWSTR, LPCWSTR, DWORD, const GUID *, const GUID *, void **);
typedef HRESULT (WINAPI *pCreateInst)(const GUID *, const GUID *, void **);
extern "C" __declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[300];
    std::map<std::string, std::vector<int>> mp; mp["a"].push_back(1);
    std::regex re(R"((\w+)-(\d+))"); std::smatch sm; std::string ss = "abc-123";
    int rg = std::regex_match(ss, sm, re) ? 1 : 0;
    std::thread th([]{ }); th.join();
    std::string w = "none"; try { throw std::runtime_error("x"); } catch (const std::exception &ex) { w = ex.what(); }
    wsprintfA(q, "x: pre-CLR rg=%d w='%s'\r\n", rg, w.c_str()); lg(q);
    HMODULE mscoree = LoadLibraryA("mscoree.dll");
    lg("x: before resolving CorBindToRuntimeEx\r\n");
    pCorBind cb = (pCorBind)GetProcAddress(mscoree, "CorBindToRuntimeEx");
    wsprintfA(q, "x: CorBindToRuntimeEx=%p\r\n", (void*)cb); lg(q);
    lg("x: after resolving CorBindToRuntimeEx\r\n");
    wsprintfA(q, "x: map still ok=%d\r\n", (int)mp.size()); lg(q);
    pCreateInst ci = (pCreateInst)GetProcAddress(mscoree, "CLRCreateInstance");
    GUID c1 = {0x9280188d,0x0e8e,0x4867,{0xb3,0x0c,0x7f,0xa8,0x38,0x84,0xe8,0xde}};
    GUID i1 = {0xd332db9e,0xb9b3,0x4125,{0x82,0x07,0xa1,0x48,0x84,0xf5,0x32,0x16}};
    void *mh = 0;
    lg("x: calling CLRCreateInstance\r\n");
    HRESULT hr = ci(&c1, &i1, &mh);
    wsprintfA(q, "x: hr=%08x p=%p\r\n", (unsigned)hr, mh); lg(q);
    return 1;
}
