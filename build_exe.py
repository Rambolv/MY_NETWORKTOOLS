#!/usr/bin/env python3
"""
GitHub Booster v2.0 - EXE 打包脚本
使用 PyInstaller 构建独立的 Windows 可执行程序
"""

import os
import sys
import shutil
import struct
import base64
import subprocess
from pathlib import Path

# ============================================================
# 配置
# ============================================================
PROJECT_ROOT = Path(__file__).parent.absolute()
ICON_PATH = PROJECT_ROOT / "resources" / "icon.ico"
OUTPUT_DIR = PROJECT_ROOT / "dist"
SPEC_NAME = "GitHubBooster"
BUILD_DIR = PROJECT_ROOT / "build"

# ============================================================
# 生成图标 (内嵌 Base64)
# ============================================================
ICON_BASE64 = """
AAABAAEAEBAAAAEAIABoBAAAFgAAACgAAAAQAAAAIAAAAAEAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAD//wAA//8AAP//AAD//wAA//8AAP//AAD//wAA//8AAP//AAD//wAA//8AAP//AAD//wAA//8A
AP//AAD//wAA//8AAP//AAD//wAA//8AAP//AAD//wAA//8AAP//AAD//wAA//8AAP//AAD//wAA//8A
AP//AAD//wAA//8AAP//AAD/3d3d/62trf+Wlpb/lpaW/62trf/d3d3//wAA//8AAP//AAD//wAA//8A
AP//AAD//wAA/9HR0f+IiIj/eXl5/3l5eX95eXl/eXl5f3l5eX+IiIj/0dHR//8AAP//AAD//wAA//8A
AP//AAD/c3Nz/3l5eX95eXl/eXl5f3l5eX95eXl/eXl5f3l5eX95eXl/c3Nz//8AAP//AAD//wAA//8A
AP//AAD/+fn5/93d3f+ioqL/eXl5f3l5eX95eXl/eXl5f3l5eX95eXl/+fn5//8AAP//AAD//wAA//8A
AP//AAD//wAA//8AAP//AAD/6enp/5GRkf95eXl/eXl5f4mJif/m5ub//wAA//8AAP//AAD//wAA//8A
AP//AAD//wAA//8AAP//AAD//wAA/8HBwf95eXl/eXl5f5mZmf//AAD//wAA//8AAP//AAD//wAA//8A
AP//AAD//wAA//8AAP//AAD//wAA/394eXl/eXl5f4iIiP//AAD//wAA//8AAP//AAD//wAA//8AAP//
AAD//wAA//8AAP//AAD//wAA/3h5eX95eXl/iIiI//8AAP//AAD//wAA//8AAP//AAD//wAA//8AAP//
AAD//wAA//8AAP//AAD/eHl5f3l5eX+IiIj//wAA//8AAP//AAD//wAA//8AAP//AAD//wAA//8AAP//
AAD//wAA//8AAP94eXl/eXl5f4iIiP//AAD//wAA//8AAP//AAD//wAA//8AAP//AAD//wAA//8AAP//
AAD//wAA/3h5eX95eXl/iIiI//8AAP//AAD/4uLi/7CwsP+JiYn/eXl5f3l5eX+JiYn/sLCw/+Li4v//
AAD//wAA//8AAP/4eXl5f3l5eX+IiIj//wAA/+bm5v98fX1/eXl5f3l5eX95eXl/eXl5f3l5eX95eXl/
eXl5f319ff/m5ub//wAA//8AAP/4eXl5f3l5eX+IiIj//wAA/7CwsP95eXl/eXl5f4CAgP+bm5v/nJ
yc/5ycnP+AgID/eXl5f3l5eX+wsLD//wAA//8AAP/4eXl5f3l5eX+IiIj//wAA/4mJif95eXl/mZm
Z//8AAP//AAD//wAA//8AAP+ZmZn/eXl5f4mJif//AAD//wAA//8AAP/4eXl5f3l5eX+IiIj//wAA/4
mJif95eXl/mZmZ//8AAP//AAD//wAA//8AAP+ZmZn/eXl5f4mJif//AAD//wAA//8AAP/4+fn5f/l5e
X95eXl/iIiI//8AAP+wsLD/eXl5f3l5eX+AgID/m5ub/5ycnP+cnJz/gICA/3l5eX95eXl/sLCw//8A
AP//AAD//wAA//j5+fl/eXl5f3l5eX+IiIj//wAA/+bm5v98fX1/eXl5f3l5eX95eXl/eXl5f3l5eX
95eXl/fX19/+bm5v//AAD//wAA//8AAP/4+fn5f/n5+f95eXl/iIiI//8AAP//AAD/4uLi/7CwsP+J
iYn/eXl5f3l5eX+JiYn/sLCw/+Li4v//AAD//wAA//8AAP//AAD/+Pn5+f/5+fn/eXl5f/z8/P//AAD
//wAA//8AAP//AAD//wAA//8AAP//AAD//wAA//8AAP//AAD//wAA//8AAP//AAD/+Pn5+f/5+fn/+f
n5////AAD//wAA//8AAP//AAD//wAA//8AAP//AAD//wAA//8AAP//AAD//wAA//8AAP//AAD//wAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAA==
"""


def create_icon():
    """从 Base64 生成 .ico 图标文件"""
    if ICON_PATH.exists():
        print(f"✓ 图标已存在: {ICON_PATH}")
        return True

    try:
        # 解码 Base64
        icon_data = base64.b64decode(ICON_BASE64.strip())

        # 如果解码后数据为空或太短，生成一个简单的 ICO
        if len(icon_data) < 22:
            raise ValueError("图标数据无效")

        ICON_PATH.parent.mkdir(parents=True, exist_ok=True)
        with open(ICON_PATH, 'wb') as f:
            f.write(icon_data)
        print(f"✓ 图标已生成: {ICON_PATH}")
        return True
    except Exception as e:
        print(f"⚠ 无法生成图标: {e}")
        return False


def create_version_info():
    """创建版本信息文件"""
    version_path = PROJECT_ROOT / "resources" / "version_info.txt"
    content = """# UTF-8
#
# For more details about fixed file info 'ffi' see:
# https://msdn.microsoft.com/en-us/library/ms646997.aspx
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers=(2, 0, 0, 0),
    prodvers=(2, 0, 0, 0),
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo(
      [
        StringTable(
          u'040904B0',
          [StringStruct(u'CompanyName', u'GitHub Booster Team'),
           StringStruct(u'FileDescription', u'GitHub Booster - 全方位 DNS 防污染 & 网络安全工具'),
           StringStruct(u'FileVersion', u'2.0.0.0'),
           StringStruct(u'InternalName', u'GitHubBooster'),
           StringStruct(u'LegalCopyright', u'Copyright (C) 2026 GitHub Booster Team'),
           StringStruct(u'OriginalFilename', u'GitHubBooster.exe'),
           StringStruct(u'ProductName', u'GitHub Booster'),
           StringStruct(u'ProductVersion', u'2.0.0.0')])
      ]),
    VarFileInfo([VarStruct(u'Translation', [1033, 1200])])
  ]
)
"""
    with open(version_path, 'w', encoding='utf-8') as f:
        f.write(content)
    print(f"✓ 版本信息文件已创建: {version_path}")
    return version_path


def build_exe():
    """使用 PyInstaller 构建 EXE"""
    print("=" * 60)
    print("  GitHub Booster v2.0 - EXE 打包")
    print("=" * 60)
    print()

    # 1. 创建图标
    create_icon()
    print()

    # 2. 创建版本信息
    version_path = create_version_info()
    print()

    # 3. 清理旧的构建文件
    for dir_path in [OUTPUT_DIR, BUILD_DIR]:
        if dir_path.exists():
            print(f" 清理旧构建: {dir_path}")
            shutil.rmtree(dir_path, ignore_errors=True)

    # 4. 构建 PyInstaller 命令
    # 使用 --onedir 模式 (比 --onefile 启动更快，调试更容易)
    # 同时生成 --onefile 作为备选
    build_modes = [
        {
            "name": "单文件模式",
            "args": ["--onefile"],
            "suffix": "",
        },
        {
            "name": "目录模式 (启动更快)",
            "args": ["--onedir", "--noconfirm"],
            "suffix": "_dir",
        },
    ]

    for mode in build_modes:
        print(f"\n{'='*60}")
        print(f"  构建: {mode['name']}")
        print(f"{'='*60}\n")

        output_name = f"{SPEC_NAME}{mode['suffix']}"

        cmd = [
            sys.executable, "-m", "PyInstaller",
            "--clean",
            "--noconfirm",
            # 窗口模式 (无控制台)
            "--windowed",
            # 输出目录
            "--distpath", str(OUTPUT_DIR),
            "--workpath", str(BUILD_DIR),
            "--specpath", str(PROJECT_ROOT),
            # 应用名称
            "--name", output_name,
            # 版本信息
            "--version-file", str(version_path),
            # 添加数据文件
            "--add-data", f"resources{os.pathsep}resources",
            # 隐藏导入 (确保所有依赖都被包含)
            "--hidden-import", "aiohttp",
            "--hidden-import", "aiohttp.web",
            "--hidden-import", "multidict",
            "--hidden-import", "yarl",
            "--hidden-import", "async_timeout",
            "--hidden-import", "charset_normalizer",
            "--hidden-import", "frozenlist",
            "--hidden-import", "aiosignal",
            "--hidden-import", "attrs",
            # 复制元数据
            "--copy-metadata", "aiohttp",
            "--copy-metadata", "multidict",
            "--copy-metadata", "yarl",
            # 图标
        ]

        if ICON_PATH.exists():
            cmd.extend(["--icon", str(ICON_PATH)])

        cmd.extend(mode["args"])

        # 主入口
        cmd.append(str(PROJECT_ROOT / "main.py"))

        # 运行 PyInstaller
        print(f"执行: {' '.join(cmd[:8])}...")
        print()

        result = subprocess.run(cmd, cwd=str(PROJECT_ROOT))

        if result.returncode == 0:
            exe_path = OUTPUT_DIR / output_name / f"{output_name}.exe" if mode["args"] == ["--onedir", "--noconfirm"] else OUTPUT_DIR / f"{output_name}.exe"
            print(f"\n✓ {mode['name']} 构建成功!")
            print(f"  输出: {exe_path}")
        else:
            print(f"\n✗ {mode['name']} 构建失败! (exit code: {result.returncode})")

    # 5. 清理临时文件
    for f in PROJECT_ROOT.glob("*.spec"):
        f.unlink(missing_ok=True)
    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR, ignore_errors=True)

    print()
    print("=" * 60)
    print("  打包完成!")
    print("=" * 60)
    print()
    print(f"  输出目录: {OUTPUT_DIR}")
    print()
    print("  文件列表:")
    for f in sorted(OUTPUT_DIR.rglob("*")):
        if f.is_file() and f.suffix in (".exe", ".dll", ".pyd"):
            size_mb = f.stat().st_size / (1024 * 1024)
            print(f"    {f.relative_to(OUTPUT_DIR)} ({size_mb:.1f} MB)")
    print()


if __name__ == "__main__":
    build_exe()
