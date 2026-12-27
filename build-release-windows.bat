@echo off
setlocal
cd /d "%~dp0"

set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"

where cargo >nul 2>&1
if errorlevel 1 (
    echo [ERROR] cargo was not found in PATH or "%USERPROFILE%\.cargo\bin".
    echo Run setup-windows.bat first to install prerequisites.
    pause
    exit /b 1
)

echo =============================================
echo Building Helmx for Windows (release)
echo =============================================
cargo build --release
if errorlevel 1 (
    echo.
    echo [ERROR] Release build failed.
    pause
    exit /b 1
)

if not exist "dist\core" mkdir "dist\core"

echo.
echo Copying executable to dist\...
copy /y "target\release\helmx.exe" "dist\helmx.exe" >nul
if errorlevel 1 (
    echo [WARNING] Could not overwrite "dist\helmx.exe".
    echo Close Helmx if it is currently running, then run this script again.
    pause
    exit /b 1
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
for %%F in ("dist\helmx.exe") do echo Executable: %%~fF (%%~zF bytes)
echo.
echo Note: For Linux and macOS builds, run the corresponding .sh script on that OS
echo       or trigger the manual GitHub Actions workflow "Manual Release Build".
echo.
pause
