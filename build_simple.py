"""
GitHub Booster - 简化 EXE 构建脚本
"""
import sys
import subprocess
from pathlib import Path

root = Path(__file__).parent
icon = root / "resources" / "icon.ico"

# 清理旧的 dist/build
import shutil
for d in [root/"dist", root/"build"]:
    if d.exists():
        shutil.rmtree(d, ignore_errors=True)
for f in root.glob("*.spec"):
    f.unlink(missing_ok=True)

# 构建命令 - 用 Onedir 模式
cmd = [
    sys.executable, "-m", "PyInstaller",
    "--clean",
    "--noconfirm",
    "--windowed",                    # 无控制台窗口
    "--name", "GitHubBooster",
    "--distpath", str(root/"dist"),
    "--workpath", str(root/"build"),
    "--specpath", str(root),
    "--hidden-import", "aiohttp",
    "--hidden-import", "aiohttp.web_reqrep",
    "--hidden-import", "multidict._multidict",
    "--hidden-import", "yarl._quoting",
]

if icon.exists():
    cmd.extend(["--icon", str(icon)])

# 添加主入口
cmd.append(str(root / "main.py"))

print("=" * 60)
print("  GitHub Booster 构建 EXE")
print("=" * 60)
print(f"  Python: {sys.executable}")
print(f"  PyInstaller: {__import__('PyInstaller').__version__}")
print()

result = subprocess.run(cmd, cwd=str(root))

if result.returncode == 0:
    print("\n✓ 构建成功!")
    exe_dir = root / "dist" / "GitHubBooster"
    exe_file = exe_dir / "GitHubBooster.exe"
    if exe_file.exists():
        size_mb = exe_file.stat().st_size / (1024 * 1024)
        print(f"  EXE: {exe_file} ({size_mb:.1f} MB)")
    print(f"  目录: {exe_dir}")
    
    # 清理 spec 文件
    for f in root.glob("*.spec"):
        f.unlink(missing_ok=True)
else:
    print(f"\n✗ 构建失败 (exit: {result.returncode})")
    sys.exit(1)
