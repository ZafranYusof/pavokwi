
import ctypes, sys
k = ctypes.WinDLL("kernel32", use_last_error=True); k.LoadLibraryW.restype = ctypes.c_void_p
h = k.LoadLibraryW(sys.argv[1]); print("handle", h, "err", ctypes.get_last_error())
