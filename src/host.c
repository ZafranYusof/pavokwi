#include <windows.h>
#include <stdio.h>
int main(int c, char **v) { HMODULE h = LoadLibraryA(v[1]); if (!h) { printf("load fail %lu\n", GetLastError()); return 1; } void *f = GetProcAddress(h, "PvkStart"); printf("f=%p\n", f); if (f) printf("ret=%d\n", ((int(*)())f)()); return 0; }
