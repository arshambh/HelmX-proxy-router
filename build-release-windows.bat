@echo off
setlocal
cd /d "%~dp0"

set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"

where cargo >nul 2>&1
if not errorlevel 1 goto cargo_ok

echo [ERROR] cargo was not found in PATH or "%USERPROFILE%\.cargo\bin".
echo Run setup-windows.bat first to install prerequisites.
goto fail

:cargo_ok
if exist "dist\helmx.exe" del /f /q "dist\helmx.exe" >nul 2>&1
if not exist "dist\HelmX.exe" goto build_step

echo Removing previous dist\HelmX.exe...
del /f /q "dist\HelmX.exe" >nul 2>&1
if exist "dist\HelmX.exe" (
    echo [ERROR] Could not remove previous "dist\HelmX.exe".
    echo Close HelmX if it is currently running, then run this script again.
    goto fail
)

:build_step
echo =============================================
echo Building HelmX for Windows [release]
echo =============================================
cargo build --release
if not errorlevel 1 goto copy_step

echo.
echo [ERROR] Release build failed.
goto fail

:copy_step
if not exist "dist\core" mkdir "dist\core"

echo.
echo Copying executable to dist\...
copy /y "target\release\HelmX.exe" "dist\HelmX.exe" >nul
if errorlevel 1 (
    echo [ERROR] Could not copy "target\release\HelmX.exe" to "dist\HelmX.exe".
    goto fail
)

if exist "core\sing-box.exe" (
    copy /y "core\*" "dist\core\" >nul
) else (
    echo [WARNING] core\sing-box.exe not found. Run setup-windows.bat to download it.
)

echo.
echo [OK] Windows release output is ready:
dir /b "dist"
echo.
for %%F in ("dist\HelmX.exe") do echo Executable: %%~fF [%%~zF bytes]
echo.
echo Note: For Linux and macOS builds, run the corresponding .sh script on that OS
echo       or trigger the manual GitHub Actions workflow "Manual Release Build".
echo.
set /p "_=Press Enter to close..."
exit /b 0

:fail
echo.
set /p "_=Press Enter to close..."
exit /b 1
