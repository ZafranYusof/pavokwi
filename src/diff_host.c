#include <windows.h>
#include <stdio.h>
int main(int argc, char **argv) {
    HMODULE h = LoadLibraryA(argv[1]);
    if (!h) { printf("load failed %lu\n", GetLastError()); return 1; }
    int (*f)(void *, void *) = (int (*)(void *, void *))GetProcAddress(h, "PvkStart");
    if (!f) { printf("no PvkStart\n"); return 2; }
    f((void *)h, 0);
    return 0;
}
