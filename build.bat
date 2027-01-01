@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
set "PYTHONUTF8=1"
set "APP_EXE=文件管理大师V1.0.exe"
set "PYCMD=python"
where python >nul 2>nul || (
  echo [错误] 未找到 python 命令，请先安装 Python 3.11+
  exit /b 1
)

set "TMPBUILD=C:\fm_build_tmp"
if exist "%TMPBUILD%" rmdir /s /q "%TMPBUILD%"
mkdir "%TMPBUILD%"
copy /y cleaner.py "%TMPBUILD%\" >nul
copy /y machine_profile.py "%TMPBUILD%\" >nul
copy /y file_sync.py "%TMPBUILD%\" >nul
copy /y fm_utils.py "%TMPBUILD%\" >nul
copy /y dir_compare.py "%TMPBUILD%\" >nul
copy /y cleaner.spec "%TMPBUILD%\" >nul
copy /y app.ico "%TMPBUILD%\" >nul
xcopy /e /i /q /y ui "%TMPBUILD%\ui\" >nul
xcopy /e /i /q /y engine "%TMPBUILD%\engine\" >nul

echo [1/3] 正在打包文件管理大师 V1.0 ...
pushd "%TMPBUILD%"
"%PYCMD%" -m PyInstaller --noconfirm --clean cleaner.spec
if errorlevel 1 (
  echo [错误] PyInstaller 打包失败，临时目录: %TMPBUILD%
  popd
  exit /b 1
)
popd

echo [2/3] 更新 exe ...
if not exist dist mkdir dist
if exist "dist\%APP_EXE%" copy /y "dist\%APP_EXE%" "dist\%APP_EXE%.prev" >nul
copy /y "%TMPBUILD%\dist\%APP_EXE%" "dist\%APP_EXE%"
if errorlevel 1 (
  echo [错误] 复制 exe 失败，临时目录: %TMPBUILD%
  exit /b 1
)

echo [3/3] 完成: %CD%\dist\%APP_EXE%
rmdir /s /q "%TMPBUILD%"
endlocal
