@echo off
chcp 65001 >nul
title Building GitHub Booster Launcher...

set CSC=%SystemRoot%\Microsoft.NET\Framework\v4.0.30319\csc.exe
set SRC=%~dp0Launcher.cs
set OUT=%~dp0..\GitHubBooster.exe

echo.
echo ========================================
echo  Building GitHub Booster Launcher
echo ========================================
echo.
echo Source: %SRC%
echo Output: %OUT%
echo.

if not exist "%SRC%" (
    echo ERROR: Source file not found!
    pause
    exit /b 1
)

"%CSC%" /nologo /target:exe /out:"%OUT%" /main:GitHubBoosterLauncher.Launcher "%SRC%"

if %ERRORLEVEL% equ 0 (
    echo.
    echo SUCCESS! Launcher created:
    dir "%OUT%" | findstr "GitHubBooster"
    echo.
    echo You can now run: GitHubBooster.exe
) else (
    echo.
    echo BUILD FAILED! (code: %ERRORLEVEL%)
)

echo.
pause
