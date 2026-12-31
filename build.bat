@echo off
REM ===========================================================================
REM  ASCII ONLY - do NOT put non-ASCII characters in this file.
REM  cmd.exe parses a .bat in the system ANSI codepage (GBK on zh-CN). A UTF-8
REM  file containing Chinese text gets shredded into garbage commands.
REM  The exe name is discovered at runtime instead of being hardcoded.
REM ===========================================================================
setlocal
cd /d "%~dp0"
set "PYTHONUTF8=1"
set "PYCMD=python"

where python >nul 2>nul || (
  echo [ERROR] python not found. Install Python 3.11+ first.
  exit /b 1
)

set "TMPBUILD=%~dp0build_tmp"
if exist "%TMPBUILD%" rmdir /s /q "%TMPBUILD%" 2>nul
mkdir "%TMPBUILD%" 2>nul
if not exist "%TMPBUILD%" (
  echo [ERROR] Cannot create work dir: %TMPBUILD%
  echo         The project folder may be read-only.
  exit /b 1
)

copy /y cleaner.py "%TMPBUILD%\" >nul
copy /y machine_profile.py "%TMPBUILD%\" >nul
copy /y file_sync.py "%TMPBUILD%\" >nul
copy /y fm_utils.py "%TMPBUILD%\" >nul
copy /y dir_compare.py "%TMPBUILD%\" >nul
copy /y cleaner.spec "%TMPBUILD%\" >nul
copy /y app.ico "%TMPBUILD%\" >nul
xcopy /e /i /q /y ui "%TMPBUILD%\ui\" >nul
xcopy /e /i /q /y engine "%TMPBUILD%\engine\" >nul

echo [1/3] Building ...
pushd "%TMPBUILD%"
"%PYCMD%" -m PyInstaller --noconfirm --clean cleaner.spec
if errorlevel 1 (
  echo [ERROR] PyInstaller failed. Work dir kept at: %TMPBUILD%
  popd
  exit /b 1
)
popd

echo [2/3] Updating exe ...
if not exist dist mkdir dist

REM Discover the built exe (name may be non-ASCII, so do not hardcode it).
REM Skip C_Cleaner.exe: the spec only builds the integration exe, but a stale
REM C_Cleaner.exe from older builds may still linger in the work dir output.
set "APP_EXE="
for %%F in ("%TMPBUILD%\dist\*.exe") do (
  if /i not "%%~nxF"=="C_Cleaner.exe" if not defined APP_EXE set "APP_EXE=%%~nxF"
)
if not defined APP_EXE (
  echo [ERROR] Build produced no exe in %TMPBUILD%\dist
  exit /b 1
)

if exist "dist\%APP_EXE%" copy /y "dist\%APP_EXE%" "dist\%APP_EXE%.prev" >nul
copy /y "%TMPBUILD%\dist\%APP_EXE%" "dist\%APP_EXE%"
if errorlevel 1 (
  echo [ERROR] Copy failed. Work dir kept at: %TMPBUILD%
  exit /b 1
)

echo [3/3] Done: %CD%\dist\%APP_EXE%
REM runtime_tmpdir='_fm_runtime' must exist before the bootloader runs;
REM the bootloader will NOT create it.
if not exist "dist\_fm_runtime" mkdir "dist\_fm_runtime" 2>nul
rmdir /s /q "%TMPBUILD%"
endlocal