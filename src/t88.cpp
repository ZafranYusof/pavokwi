#include <windows.h>
#include <string>
#include <regex>
#include <map>
#include <vector>
static void lg(const char *s){HANDLE f=CreateFileA("C:\\tmp\\pavokwi\\rev2.txt",FILE_APPEND_DATA,FILE_SHARE_READ,0,OPEN_ALWAYS,0,0);if(f!=INVALID_HANDLE_VALUE){DWORD w;WriteFile(f,s,lstrlenA(s),&w,0);CloseHandle(f);}}
extern "C" __declspec(dllexport) int PvkStart(void *base, void *e)
{
    char q[300];
    lg("a: start\r\n");
    std::map<std::string, std::vector<int>> mp;
    for (int i = 0; i < 2000; i++) mp["k" + std::to_string(i % 50)].push_back(i);
    wsprintfA(q, "a: map=%zu\r\n", mp.size()); lg(q);
    lg("a: before regex\r\n");
    std::regex re(R"((\w+)-(\d+))");
    lg("a: regex constructed\r\n");
    std::smatch sm; std::string s = "abc-123";
    int ok = std::regex_match(s, sm, re) ? 1 : 0;
    wsprintfA(q, "a: regex=%d\r\n", ok); lg(q);
    return 1;
}
