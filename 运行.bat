@echo off
chcp 65001 >nul
title 文件管理大师 V1.0
cd /d "%~dp0"
python cleaner.py %*
pause
