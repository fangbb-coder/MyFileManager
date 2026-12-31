@echo off
REM ===========================================================================
REM  ASCII ONLY - do NOT put non-ASCII characters in this file.
REM  cmd.exe parses a .bat in the system ANSI codepage (GBK on zh-CN). A UTF-8
REM  file containing Chinese text gets shredded into garbage commands
REM  ("'xxx' is not recognized as an internal or external command"), because
REM  chcp 65001 only affects the console AFTER parsing, not the parsing itself.
REM ===========================================================================
setlocal
cd /d "%~dp0"

set "RUNTIME_DIR=%~dp0_fm_runtime"

REM PyInstaller onefile unpacks itself into runtime_tmpdir ("_fm_runtime",
REM resolved against the CURRENT WORKING DIRECTORY). The bootloader does NOT
REM create that directory; without it startup fails with
REM "Could not create temporary directory!".
if not exist "%RUNTIME_DIR%" mkdir "%RUNTIME_DIR%" 2>nul

REM Pick the application exe without hardcoding its non-ASCII filename.
REM Skip helper/legacy exes that may also sit in this folder.
set "APP_EXE="
for %%F in ("%~dp0*.exe") do (
  if /i not "%%~nxF"=="C_Cleaner.exe" ^
  if /i not "%%~nxF"=="file_master.exe" ^
  if /i not "%%~nxF"=="app_probe.exe" ^
  if /i not "%%~nxF"=="cleaner.exe" ^
  if not defined APP_EXE set "APP_EXE=%%~nxF"
)

if not defined APP_EXE goto no_exe

if exist "%RUNTIME_DIR%" goto run_it

REM exe folder is read-only: fall back to a writable temp dir for this run.
set "TEMP=%LOCALAPPDATA%\Temp\fm_runtime"
set "TMP=%TEMP%"
if not exist "%TEMP%" mkdir "%TEMP%" 2>nul

:run_it
start "" /d "%~dp0" "%APP_EXE%"
goto done

:no_exe
echo [ERROR] Cannot find the application exe in this folder:
echo         %~dp0
echo         Keep this script in the same folder as the exe.
pause

:done
endlocal