@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"

echo ====================================================================
echo   1-Klick Windows-EXE-Generator
echo ====================================================================
echo.

set "PATH=C:\Program Files\nodejs;%PATH%"

where node >nul 2>&1
if errorlevel 1 (
    echo [FEHLER] Node.js wurde auf diesem System nicht gefunden.
    echo.
    echo Bitte installieren Sie Node.js ^(LTS^) von:
    echo   https://nodejs.org/
    echo.
    echo Starten Sie dieses Skript danach einfach erneut.
    echo.
    pause
    exit /b 1
)

where npm >nul 2>&1
if errorlevel 1 (
    echo [FEHLER] npm wurde auf diesem System nicht gefunden.
    echo.
    echo Bitte installieren Sie Node.js ^(LTS^) von:
    echo   https://nodejs.org/
    echo.
    echo Starten Sie dieses Skript danach einfach erneut.
    echo.
    pause
    exit /b 1
)

where powershell.exe >nul 2>&1
if errorlevel 1 (
    echo [FEHLER] Windows PowerShell wurde nicht gefunden.
    pause
    exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0packaging\build_exe.ps1"
if errorlevel 1 (
    echo.
    echo [FEHLER] Der Build-Vorgang wurde mit einem Fehler beendet.
    pause
    exit /b 1
)

echo.
echo Build erfolgreich abgeschlossen.
pause
exit /b 0
