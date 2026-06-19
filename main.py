#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GitHub Booster v2.0 - 全方位 DNS 防污染工具
============================================
解决 GitHub 访问断联、DNS 污染问题

核心特性:
  🔒 7层 DNS 解析引擎 (DoH/DoT/UDP/系统/EDNS/DNSSEC)
  🧠 智能共识选举算法 - 交叉验证找出最可靠 IP
  📝 Hosts 智能管理 - 自动备份/更新/恢复
  🔍 IP 智能扫描 - TCP Ping + SSL 验证
  ⚙️ 系统 DNS/代理自动配置
  🚀 一键优化 - 全自动诊断+修复
  📊 实时诊断仪表盘

融合开源项目:
  - GitHub520 (521xueweihan) - 多源 DoH + TCP ping
  - ineo6/hosts - LRU缓存 + Provider机制
  - cnNetTool (sinspired) - DNS测速 + SSL验证
  - GitHub-IP-hosts (ittuann) - CI自动化
  - TinsFox/github-hosts - Cloudflare Workers

作者: GitHub Booster Team
版本: 2.0.0
"""

import sys
import os
import ctypes
import subprocess


def check_admin():
    """检查并提示管理员权限"""
    try:
        is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
        if not is_admin:
            print("=" * 60)
            print("⚠  建议以管理员身份运行以获得完整功能")
            print("   右键 -> 以管理员身份运行")
            print("=" * 60)
            print()
            print("非管理员模式下以下功能受限:")
            print("  • Hosts 文件写入")
            print("  • 系统 DNS 设置")
            print("  • 系统代理设置")
            print()
    except Exception:
        pass


def check_dependencies():
    """检查依赖是否安装"""
    missing = []
    try:
        import aiohttp
    except ImportError:
        missing.append("aiohttp")

    try:
        import tkinter
    except ImportError:
        missing.append("tkinter (python-tk)")

    if missing:
        print("缺少必要的依赖包:")
        for pkg in missing:
            print(f"  - {pkg}")
        print()
        print("请运行: pip install -r requirements.txt")
        print()
        # 尝试自动安装
        if "aiohttp" in missing:
            print("正在安装依赖...")
            subprocess.run(
                [sys.executable, "-m", "pip", "install", "-r",
                 os.path.join(os.path.dirname(__file__), "requirements.txt")],
                capture_output=True
            )
            # 重新检查
            try:
                import aiohttp
                print("依赖安装成功!")
            except ImportError:
                print("自动安装失败，请手动安装依赖")
                sys.exit(1)
        return False
    return True


def main():
    """主入口"""
    print("GitHub Booster v2.0 - 全方位 DNS 防污染工具")
    print("=" * 50)

    # 检查管理员权限
    check_admin()

    # 检查依赖
    check_dependencies()

    # 启动 GUI
    try:
        from github_booster.app import main as gui_main
        gui_main()
    except ImportError as e:
        print(f"导入错误: {e}")
        print("请确保在项目根目录运行: python main.py")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n用户中断")
        sys.exit(0)


if __name__ == "__main__":
    main()
