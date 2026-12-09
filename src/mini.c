int f(void){return 1;}
__declspec(dllexport) int g(void){return f();}
