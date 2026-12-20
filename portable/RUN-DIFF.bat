@echo off
setlocal
rem Portable differential check: needs nothing installed.
rem Runs the same payload through the real Windows loader and through the
rem reflective stub, then compares the two logs byte for byte.
set WORK=C:\tmp\pavokwi
if not exist "%WORK%" mkdir "%WORK%"

copy /Y "%~dp0diff_host.exe"    "%WORK%\" >nul
copy /Y "%~dp0diff_payload.dll" "%WORK%\" >nul
copy /Y "%~dp0diff_stub.exe"    "%WORK%\" >nul

del "%WORK%\rev2.txt" 2>nul
"%WORK%\diff_host.exe" "%WORK%\diff_payload.dll"
ping -n 3 127.0.0.1 >nul
if exist "%WORK%\rev2.txt" copy /Y "%WORK%\rev2.txt" "%WORK%\real.txt" >nul
del "%WORK%\rev2.txt" 2>nul

"%WORK%\diff_stub.exe"
ping -n 4 127.0.0.1 >nul
if exist "%WORK%\rev2.txt" copy /Y "%WORK%\rev2.txt" "%WORK%\stub.txt" >nul

fc /b "%WORK%\real.txt" "%WORK%\stub.txt" >nul
if errorlevel 1 (
  echo.
  echo DIFFERENT - the stub diverged from the real loader:
  fc "%WORK%\real.txt" "%WORK%\stub.txt"
  echo.
  echo Real loader log: %WORK%\real.txt
  echo Stub log       : %WORK%\stub.txt
) else (
  echo.
  echo IDENTICAL - the stub reproduced every fact the real loader produced.
)
echo.
pause
