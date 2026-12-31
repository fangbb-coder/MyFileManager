@echo off
REM ASCII only - cmd parses .bat in the system ANSI codepage.
setlocal
cd /d "%~dp0"
title File Manager V1.0 (dev run)
set "PYTHONUTF8=1"
python cleaner.py %*
pause
endlocal