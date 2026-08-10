@echo off
setlocal EnableExtensions
cd /d "%~dp0"

where pwsh.exe >nul 2>&1
if errorlevel 1 (
    echo [ERROR] PowerShell 7 ^(pwsh.exe^) wurde nicht gefunden.
    echo Bitte PowerShell 7 installieren und danach erneut starten.
    pause
    exit /b 90
)

if not exist "%~dp0config\config.json" (
    if exist "%~dp0config\config.example.json" (
        copy /Y "%~dp0config\config.example.json" "%~dp0config\config.json" >nul
    ) else (
        echo [ERROR] config\config.example.json wurde nicht gefunden.
        pause
        exit /b 90
    )
)

echo DriverRiskScout 3.1.0 - Self-Test...
echo Agent path: %~dp0
echo Main script: %~dp0DriverRiskScout.ps1
echo.
pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Test-DriverRiskScout.ps1"
if errorlevel 1 (
    echo.
    echo [ERROR] Der DriverRiskScout Self-Test ist fehlgeschlagen.
    echo Der Scan wurde aus Sicherheitsgruenden nicht gestartet.
    pause
    exit /b 90
)

echo.
echo Starte DriverRiskScout 3.1.0 mit PowerShell 7...
echo.

pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0DriverRiskScout.ps1" -ConfigPath "%~dp0config\config.json"

set "rc=%ERRORLEVEL%"
echo.
echo DriverRiskScout beendet. ExitCode=%rc%
pause
exit /b %rc%
