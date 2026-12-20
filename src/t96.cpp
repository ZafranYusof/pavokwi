#include <windows.h>
#include <string>
#include <map>
#include <vector>
#include <regex>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
typedef HRESULT (WINAPI *pCreateInst)(const GUID *, const GUID *, void **);
extern "C" __declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[300];
    std::map<std::string, std::vector<int>> mp;
    for (int i = 0; i < 2000; i++) mp["k" + std::to_string(i % 50)].push_back(i);
    std::regex re(R"((\w+)-(\d+))"); std::smatch sm; std::string s = "abc-123";
    int regok = std::regex_match(s, sm, re) ? 1 : 0;
    lg("w: STL alive, calling CLR\r\n");
    HMODULE mscoree = LoadLibraryA("mscoree.dll");
    pCreateInst ci = (pCreateInst)GetProcAddress(mscoree, "CLRCreateInstance");
    GUID clsidMetaHost = {0x9280188d,0x0e8e,0x4867,{0xb3,0x0c,0x7f,0xa8,0x38,0x84,0xe8,0xde}};
    GUID iidMetaHost = {0xd332db9e,0xb9b3,0x4125,{0x82,0x07,0xa1,0x48,0x84,0xf5,0x32,0x16}};
    void *mh = 0;
    HRESULT hr = ci(&clsidMetaHost, &iidMetaHost, &mh);
    wsprintfA(q, "w: CLR hr=%08x p=%p\r\n", (unsigned)hr, mh); lg(q);
    /* now keep using STL after the CLR loaded */
    mp["after"].push_back(1);
    std::string t = "after-" + std::to_string(mp.size());
    wsprintfA(q, "w: after map=%d str='%s' regex=%d\r\n", (int)mp.size(), t.c_str(), regok); lg(q);
    std::regex re2(R"((after)-(\d+))");
    wsprintfA(q, "w: regex2=%d\r\n", std::regex_match(t, re2) ? 1 : 0); lg(q);
    lg("w: end\r\n");
    return 1;
}
