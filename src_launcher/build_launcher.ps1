<#
.SYNOPSIS
    GitHub Booster Launcher - 构建 Windows 原生 EXE 启动器
.DESCRIPTION
    使用 C# 编译器 (csc.exe) 编译启动器，生成可以直接运行的 EXE
    输出到项目根目录: GitHubBooster.exe
#>

$ErrorActionPreference = "Stop"

Write-Host "=" * 55 -ForegroundColor Cyan
Write-Host "  GitHub Booster Launcher - 构建启动器" -ForegroundColor Cyan
Write-Host "=" * 55 -ForegroundColor Cyan
Write-Host ""

# 查找 C# 编译器
$csc = Get-Command "csc.exe" -ErrorAction SilentlyContinue
if (-not $csc) {
    $cscPath = "C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe"
    if (-not (Test-Path $cscPath)) {
        Write-Host "✗ 找不到 C# 编译器 (csc.exe)!" -ForegroundColor Red
        Write-Host "  请安装 .NET Framework 开发包" -ForegroundColor Red
        exit 1
    }
} else {
    $cscPath = $csc.Source
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$srcFile = Join-Path $scriptDir "Launcher.cs"
$outputFile = Join-Path $scriptDir ".." "GitHubBooster.exe"
$outputFile = Resolve-Path $outputFile -ErrorAction SilentlyContinue
if (-not $outputFile) {
    $outputFile = Join-Path (Get-Item $scriptDir).Parent.FullName "GitHubBooster.exe"
}

Write-Host "📁 源文件: $srcFile" -ForegroundColor Gray
Write-Host "📦 输出:   $outputFile" -ForegroundColor Gray
Write-Host "🔧 编译器: $cscPath" -ForegroundColor Gray
Write-Host ""

if (-not (Test-Path $srcFile)) {
    Write-Host "✗ 找不到源文件!" -ForegroundColor Red
    exit 1
}

# 检查源文件最后修改时间 vs 输出文件
$rebuild = $true
if (Test-Path $outputFile) {
    $srcTime = (Get-Item $srcFile).LastWriteTime
    $outTime = (Get-Item $outputFile).LastWriteTime
    if ($srcTime -lt $outTime) {
        $rebuild = $false
        Write-Host "✓ 启动器已是最新版本，无需重新编译" -ForegroundColor Green
        Write-Host ""
        $outSize = (Get-Item $outputFile).Length
        Write-Host "  EXE: $outputFile" -ForegroundColor Gray
        Write-Host "  大小: $([math]::Round($outSize/1KB, 1)) KB" -ForegroundColor Gray
        exit 0
    }
}

# 编译
Write-Host "🛠️  正在编译..." -ForegroundColor Yellow

$process = Start-Process -FilePath $cscPath -ArgumentList @(
    "/nologo",
    "/target:exe",
    "/out:`"$outputFile`"",
    "/platform:anycpu",
    "/main:GitHubBoosterLauncher.Launcher",
    "`"$srcFile`""
) -NoNewWindow -Wait -PassThru

if ($process.ExitCode -eq 0) {
    Write-Host ""
    Write-Host "✓ 构建成功!" -ForegroundColor Green
    Write-Host ""
    $outSize = (Get-Item $outputFile).Length
    Write-Host "  EXE: $outputFile" -ForegroundColor Gray
    Write-Host "  大小: $([math]::Round($outSize/1KB, 1)) KB" -ForegroundColor Gray
    Write-Host "  类型: Windows 原生可执行程序" -ForegroundColor Gray
    Write-Host ""
    Write-Host "现在可以直接运行 GitHubBooster.exe 启动了!" -ForegroundColor Cyan
} else {
    Write-Host ""
    Write-Host "✗ 构建失败! (错误码: $($process.ExitCode))" -ForegroundColor Red
    Write-Host ""
    Write-Host "请检查源文件语法:" -ForegroundColor Yellow
    Write-Host "  $srcFile" -ForegroundColor Gray
    exit 1
}
