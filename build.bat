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
REM 上次构建失败可能残留 %TMPBUILD%\dist。先 del 去掉只读文件再 rmdir:
REM rmdir /s 遇到只读/被占用文件会失败,del /f 能清掉只读属性。
REM 清理失败不中断构建,但所有文件都已被 del 清掉,旧 exe 不会被当成本次产物。
if exist "%TMPBUILD%" del /f /s /q "%TMPBUILD%\*" >nul 2>nul
if exist "%TMPBUILD%" rmdir /s /q "%TMPBUILD%" >nul 2>nul
if exist "%TMPBUILD%" ping -n 3 127.0.0.1 >nul
if exist "%TMPBUILD%" rmdir /s /q "%TMPBUILD%" >nul 2>nul
mkdir "%TMPBUILD%" >nul 2>nul
if not exist "%TMPBUILD%" (
  echo [错误] 无法创建临时目录: %TMPBUILD%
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
REM 收尾:先 del 去掉只读文件再 rmdir。刚生成的 exe 常被杀软扫描或延迟释放句柄
REM 占用,直接 rmdir /s /q 会报 "The directory is not empty.";等 2 秒重试一次,
REM 仍失败只提示手动删除,不让构建以非 0 退出、也不再打出无用报错。
if exist "%TMPBUILD%" del /f /s /q "%TMPBUILD%\*" >nul 2>nul
if exist "%TMPBUILD%" rmdir /s /q "%TMPBUILD%" >nul 2>nul
if exist "%TMPBUILD%" ping -n 3 127.0.0.1 >nul
if exist "%TMPBUILD%" rmdir /s /q "%TMPBUILD%" >nul 2>nul
if exist "%TMPBUILD%" (
  echo [提示] 临时目录未完全清理: %TMPBUILD%
  echo        多为杀毒软件扫描占用，可稍后手动删除，不影响 dist 产物。
) else (
  echo [清理] 临时目录已删除: %TMPBUILD%
)
endlocal
exit /b 0
