@echo off
REM Build the pavokwi reflective stager (Windows x64, mingw-w64).
REM   build.bat            -> default 1 MB stash
REM   build.bat 4          -> 4 MB stash (for big payloads)
setlocal
set PATH=C:\msys64\mingw64\bin;%PATH%
set STASH=%~1
if "%STASH%"=="" set STASH=1
set DEF=
if not "%STASH%"=="1" set DEF=-DPVK_STASH_SIZE=%STASH%*1024*1024
cd /d "%~dp0src"
echo [*] building stub (stash %STASH% MB)...
gcc -O2 %DEF% -Wl,--image-base,0x10000000 -Wl,--no-insert-timestamp -o "..\out\stub.exe" stub3.c -lkernel32 -lws2_32
if errorlevel 1 ( echo [!] stub build failed & exit /b 1 )
echo [*] done: out\stub.exe
endlocal
