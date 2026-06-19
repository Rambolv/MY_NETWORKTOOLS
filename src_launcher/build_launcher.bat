@echo off
chcp 65001 >nul
title GitHub Booster Launcher - Build

echo ============================================
echo  GitHub Booster Launcher - 构建
echo ============================================
echo.

set CSC=C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe
set SRC=%~dp0Launcher.cs
set OUT=%~dp0..\GitHubBooster.exe

echo 📁 源文件: %SRC%
echo 📦 输出: %OUT%
echo.

if not exist "%SRC%" (
    echo ✗ 找不到源文件: %SRC%
    pause
    exit /b 1
)

echo 🛠️  正在编译...
"%CSC%" /nologo /target:exe /out:"%OUT%" /platform:anycpu /main:GitHubBoosterLauncher.Launcher "%SRC%"

if %ERRORLEVEL% equ 0 (
    echo.
    echo ✓ 构建成功!
    echo.
    dir "%OUT%"
    echo.
    echo 📌 文件大小:
    for %%F in ("%OUT%") do echo    %%~zF 字节
) else (
    echo.
    echo ✗ 构建失败! (错误码: %ERRORLEVEL%)
    echo.
    echo 请检查源文件语法是否正确。
)

echo.
pause
