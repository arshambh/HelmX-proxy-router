@echo off
setlocal
cd /d "%~dp0"

set "SING_BOX_VER=1.14.11"

echo =============================================
echo Helmx Windows Prerequisites Setup
echo =============================================
echo.

echo [1/3] Checking Rust toolchain (cargo)...
set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
where cargo >nul 2>&1
if errorlevel 1 (
    echo Rust not found. Installing via winget...
    where winget >nul 2>&1
    if errorlevel 1 (
        echo [ERROR] winget not found. Install Rust manually from https://rustup.rs
    ) else (
        winget install --id Rustlang.Rustup -e --source winget
        echo [INFO] Open a new terminal if cargo is not yet on PATH.
    )
) else (
    cargo --version
)

echo.
echo [2/3] Checking Visual Studio C++ Build Tools (MSVC)...
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
    for /f "usebackq tokens=*" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VS_PATH=%%I"
)
if defined VS_PATH (
    echo Found MSVC tools at: %VS_PATH%
) else (
    echo [WARNING] MSVC C++ Build Tools not detected.
    echo Installing via winget...
    where winget >nul 2>&1
    if errorlevel 1 (
        echo Install manually from https://visualstudio.microsoft.com/visual-cpp-build-tools/
    ) else (
        winget install --id Microsoft.VisualStudio.2022.BuildTools -e --override "--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
    )
)

echo.
echo [3/3] Checking sing-box core (v%SING_BOX_VER%)...
if exist "core\sing-box.exe" (
    echo Found core\sing-box.exe
    "core\sing-box.exe" version
) else (
    if not exist "core" mkdir "core"
    echo Downloading sing-box v%SING_BOX_VER% (windows-amd64)...
    powershell -NoProfile -ExecutionPolicy Bypass -Command ^
        "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; $url='https://github.com/SagerNet/sing-box/releases/download/v%SING_BOX_VER%/sing-box-%SING_BOX_VER%-windows-amd64.zip'; Invoke-WebRequest -Uri $url -OutFile 'core\sing-box.zip' -TimeoutSec 120; Expand-Archive -Path 'core\sing-box.zip' -DestinationPath 'core\tmp' -Force; $exe=Get-ChildItem 'core\tmp' -Recurse -Filter 'sing-box.exe' | Select-Object -First 1; Move-Item $exe.FullName 'core\sing-box.exe' -Force; Get-ChildItem 'core\tmp' -Recurse -Filter '*.dll' | Move-Item -Destination 'core\' -Force; Remove-Item 'core\tmp','core\sing-box.zip' -Recurse -Force"
    if errorlevel 1 (
        echo [ERROR] Failed to download sing-box. Check your connection or download it manually from GitHub Releases.
    ) else (
        echo [OK] Installed core\sing-box.exe
    )
)

echo.
echo [DONE] Setup finished. You can now run build-release-windows.bat
echo.
pause
