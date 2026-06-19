"""
Hosts 文件管理模块

功能：
1. 读写系统 hosts 文件
2. 自动获取 GitHub 真实 IP 并写入 hosts
3. hosts 文件备份与恢复
4. 多 IP 轮询支持
5. hosts 内容智能合并
6. 管理员权限提示
"""

import os
import re
import shutil
import time
import asyncio
import subprocess
import tempfile
from typing import List, Dict, Optional, Tuple
from datetime import datetime
from dataclasses import dataclass, field
from pathlib import Path


# Windows 系统 hosts 文件路径
HOSTS_PATH = r"C:\Windows\System32\drivers\etc\hosts"
HOSTS_BACKUP_DIR = os.path.join(os.path.dirname(HOSTS_PATH), "hosts_backup")

# GitHub Booster 标记，用于识别由本工具添加的条目
BOOSTER_MARKER_START = "# === GitHub Booster DNS Fix Start ==="
BOOSTER_MARKER_END = "# === GitHub Booster DNS Fix End ==="

# 默认需要写入 hosts 的域名
GITHUB_HOSTS_DOMAINS = [
    "github.com",
    "api.github.com",
    "assets-cdn.github.com",
    "codeload.github.com",
    "raw.githubusercontent.com",
    "gist.github.com",
    "github.githubassets.com",
    "avatars.githubusercontent.com",
    "avatars0.githubusercontent.com",
    "avatars1.githubusercontent.com",
    "avatars2.githubusercontent.com",
    "avatars3.githubusercontent.com",
    "avatars4.githubusercontent.com",
    "camo.githubusercontent.com",
    "cloud.githubusercontent.com",
    "desktop.githubusercontent.com",
    "favicons.githubusercontent.com",
    "media.githubusercontent.com",
    "objects.githubusercontent.com",
    "releases.githubusercontent.com",
    "user-images.githubusercontent.com",
    "pipelines.actions.githubusercontent.com",
    "education.github.com",
    "pages.github.com",
    "docs.github.com",
    "support.github.com",
]


@dataclass
class HostsEntry:
    """Hosts 文件条目"""
    ip: str
    domains: List[str]
    is_active: bool = True
    is_booster: bool = False  # 是否由本工具添加
    comment: str = ""


@dataclass
class HostsBackup:
    """Hosts 备份信息"""
    path: str
    timestamp: float
    size: int
    description: str = ""


class HostsManager:
    """
    Hosts 文件管理器
    管理 GitHub 相关域名的 hosts 映射
    """

    def __init__(self):
        self._backup_dir = HOSTS_BACKUP_DIR
        self._ensure_backup_dir()

    def _ensure_backup_dir(self):
        """确保备份目录存在"""
        os.makedirs(self._backup_dir, exist_ok=True)

    # ========== 读取/写入 hosts ==========

    def read_hosts(self) -> List[str]:
        """读取 hosts 文件内容"""
        try:
            with open(HOSTS_PATH, 'r', encoding='utf-8') as f:
                return f.readlines()
        except PermissionError:
            raise PermissionError("权限不足：无法读取 hosts 文件，请以管理员身份运行")
        except FileNotFoundError:
            return []
        except Exception as e:
            raise Exception(f"读取 hosts 文件失败: {e}")

    def write_hosts(self, lines: List[str]):
        """写入 hosts 文件（需要管理员权限）"""
        try:
            # 写入临时文件再替换，防止写入中断导致文件损坏
            fd, tmp_path = tempfile.mkstemp(prefix="hosts_", dir=os.path.dirname(HOSTS_PATH))
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                f.writelines(lines)
            shutil.move(tmp_path, HOSTS_PATH)
        except PermissionError:
            raise PermissionError("权限不足：无法写入 hosts 文件，请以管理员身份运行")
        except Exception as e:
            raise Exception(f"写入 hosts 文件失败: {e}")

    # ========== 备份与恢复 ==========

    def backup(self, description: str = "") -> HostsBackup:
        """
        备份当前 hosts 文件
        返回备份信息
        """
        timestamp = time.time()
        backup_name = f"hosts_backup_{datetime.fromtimestamp(timestamp).strftime('%Y%m%d_%H%M%S')}"
        backup_path = os.path.join(self._backup_dir, backup_name)

        try:
            shutil.copy2(HOSTS_PATH, backup_path)
            backup = HostsBackup(
                path=backup_path,
                timestamp=timestamp,
                size=os.path.getsize(backup_path),
                description=description or f"自动备份 {datetime.fromtimestamp(timestamp)}"
            )
            return backup
        except FileNotFoundError:
            # hosts 文件不存在，创建一个空的备份记录
            return HostsBackup(
                path=backup_path,
                timestamp=timestamp,
                size=0,
                description=description or "空备份"
            )
        except Exception as e:
            raise Exception(f"备份 hosts 文件失败: {e}")

    def list_backups(self) -> List[HostsBackup]:
        """列出所有备份"""
        backups = []
        if not os.path.exists(self._backup_dir):
            return backups

        for fname in sorted(os.listdir(self._backup_dir), reverse=True):
            fpath = os.path.join(self._backup_dir, fname)
            if os.path.isfile(fpath):
                backups.append(HostsBackup(
                    path=fpath,
                    timestamp=os.path.getmtime(fpath),
                    size=os.path.getsize(fpath),
                    description=fname
                ))
        return backups

    def restore(self, backup_path: str) -> bool:
        """从备份恢复 hosts 文件"""
        if not os.path.exists(backup_path):
            raise FileNotFoundError(f"备份文件不存在: {backup_path}")

        try:
            # 先备份当前文件
            self.backup("恢复前自动备份")
            shutil.copy2(backup_path, HOSTS_PATH)
            return True
        except Exception as e:
            raise Exception(f"恢复 hosts 文件失败: {e}")

    # ========== 解析/生成 hosts 内容 ==========

    def parse_entries(self) -> List[HostsEntry]:
        """解析 hosts 文件中的条目"""
        lines = self.read_hosts()
        entries = []
        ip_domain_map: Dict[str, HostsEntry] = {}
        in_booster_section = False

        for line in lines:
            stripped = line.strip()

            # 检测 booster 标记
            if BOOSTER_MARKER_START in stripped:
                in_booster_section = True
                continue
            if BOOSTER_MARKER_END in stripped:
                in_booster_section = False
                continue

            # 跳过注释和空行
            if not stripped or stripped.startswith('#'):
                continue

            # 解析 IP 和域名
            parts = stripped.split()
            if len(parts) >= 2:
                ip = parts[0]
                # 验证 IP 格式
                if not re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', ip):
                    continue

                domains = parts[1:]
                if ip in ip_domain_map:
                    ip_domain_map[ip].domains.extend(domains)
                else:
                    entry = HostsEntry(
                        ip=ip,
                        domains=domains,
                        is_booster=in_booster_section
                    )
                    ip_domain_map[ip] = entry
                    entries.append(entry)

        return entries

    def generate_hosts_content(self, ip_mapping: Dict[str, List[str]],
                               preserve_existing: bool = True) -> List[str]:
        """
        生成 hosts 文件内容

        参数:
            ip_mapping: {ip: [域名列表]}
            preserve_existing: 是否保留原有的非 GitHub 条目
        """
        existing_lines = self.read_hosts() if preserve_existing else []
        new_lines = []

        # 添加文件头注释
        new_lines.append(f"# GitHub Hosts - 由 GitHub Booster 生成\n")
        new_lines.append(f"# 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        new_lines.append(f"# 本工具: GitHub Booster\n")
        new_lines.append(f"# 说明: 通过 hosts 文件直连 GitHub，绕过 DNS 污染\n")
        new_lines.append("\n")

        # 复制原有内容，但移除旧的 booster 区块
        if preserve_existing:
            in_booster = False
            for line in existing_lines:
                if BOOSTER_MARKER_START in line:
                    in_booster = True
                    continue
                if BOOSTER_MARKER_END in line:
                    in_booster = False
                    continue
                if not in_booster:
                    new_lines.append(line)

        # 确保末尾有换行
        if new_lines and not new_lines[-1].endswith('\n'):
            new_lines.append('\n')

        # 添加新的 booster 区块
        new_lines.append(f"\n{BOOSTER_MARKER_START}\n")
        new_lines.append(f"# 以下条目由 GitHub Booster 自动管理 - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

        for ip, domains in ip_mapping.items():
            domain_str = " ".join(domains)
            new_lines.append(f"{ip:<16} {domain_str}\n")

        new_lines.append(f"{BOOSTER_MARKER_END}\n")

        return new_lines

    # ========== 核心操作 ==========

    async def update_hosts_with_best_ips(self,
                                          ip_mapping: Dict[str, List[str]],
                                          backup_before: bool = True) -> Dict:
        """
        使用最优 IP 更新 hosts 文件

        参数:
            ip_mapping: {ip: [域名列表]}
            backup_before: 更新前是否备份

        返回: 操作结果
        """
        result = {
            "success": False,
            "backup": None,
            "entries_added": 0,
            "domains_covered": 0,
            "error": ""
        }

        try:
            # 先备份
            if backup_before:
                result["backup"] = self.backup("更新 hosts 前自动备份")

            # 生成新内容
            new_lines = self.generate_hosts_content(ip_mapping, preserve_existing=True)

            # 写入
            self.write_hosts(new_lines)

            # 统计
            total_domains = set()
            for domains in ip_mapping.values():
                total_domains.update(domains)

            result["success"] = True
            result["entries_added"] = sum(len(d) for d in ip_mapping.values())
            result["domains_covered"] = len(total_domains)

        except PermissionError as e:
            result["error"] = str(e)
        except Exception as e:
            result["error"] = str(e)

        return result

    def clear_booster_entries(self, backup_before: bool = True) -> Dict:
        """
        清除所有由本工具添加的 hosts 条目

        返回: 操作结果
        """
        result = {
            "success": False,
            "backup": None,
            "entries_removed": 0,
            "error": ""
        }

        try:
            if backup_before:
                result["backup"] = self.backup("清除 booster 条目前自动备份")

            lines = self.read_hosts()
            new_lines = []
            in_booster = False
            removed_count = 0

            for line in lines:
                if BOOSTER_MARKER_START in line:
                    in_booster = True
                    removed_count += 1
                    continue
                if BOOSTER_MARKER_END in line:
                    in_booster = False
                    removed_count += 1
                    continue
                if not in_booster:
                    new_lines.append(line)

            self.write_hosts(new_lines)
            result["success"] = True
            result["entries_removed"] = removed_count

        except Exception as e:
            result["error"] = str(e)

        return result

    def is_booster_active(self) -> bool:
        """检查 booster hosts 配置是否已生效"""
        try:
            content = self.read_hosts()
            for line in content:
                if BOOSTER_MARKER_START in line:
                    return True
            return False
        except Exception:
            return False

    def get_current_github_entries(self) -> Dict[str, List[str]]:
        """获取当前 hosts 中 GitHub 相关域名映射"""
        entries = self.parse_entries()
        github_map = {}

        github_domains_set = set(d.lower() for d in GITHUB_HOSTS_DOMAINS)

        for entry in entries:
            for domain in entry.domains:
                if domain.lower() in github_domains_set:
                    if entry.ip not in github_map:
                        github_map[entry.ip] = []
                    github_map[entry.ip].append(domain)

        return github_map

    def verify_hosts_effect(self) -> Dict:
        """
        验证 hosts 配置是否生效
        通过实际 DNS 解析检查
        """
        import socket
        result = {
            "working": [],
            "not_working": [],
            "errors": []
        }

        entries = self.parse_entries()
        github_entries = [e for e in entries if any(
            d.lower() in {gd.lower() for gd in GITHUB_HOSTS_DOMAINS}
            for d in e.domains
        )]

        for entry in github_entries:
            for domain in entry.domains:
                try:
                    resolved = socket.getaddrinfo(domain, 80, socket.AF_INET)
                    actual_ips = set(r[4][0] for r in resolved)

                    if entry.ip in actual_ips:
                        result["working"].append(f"{domain} -> {entry.ip}")
                    else:
                        result["not_working"].append(
                            f"{domain} -> 期望 {entry.ip}, 实际 {', '.join(actual_ips)}"
                        )
                except Exception as e:
                    result["errors"].append(f"{domain}: {e}")

        return result

    # ========== 管理员权限检查 ==========

    @staticmethod
    def is_admin() -> bool:
        """检查是否以管理员权限运行"""
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False

    @staticmethod
    def request_admin_restart():
        """
        请求以管理员身份重新启动
        仅在 Windows 上有效
        """
        import sys
        if sys.platform != 'win32':
            return False

        try:
            import ctypes
            if not ctypes.windll.shell32.IsUserAnAdmin():
                ctypes.windll.shell32.ShellExecuteW(
                    None, "runas", sys.executable, " ".join(sys.argv), None, 1
                )
                return True
        except Exception:
            pass
        return False


# ========== 便捷函数 ==========

def check_hosts_status() -> Dict:
    """检查 hosts 配置状态"""
    mgr = HostsManager()
    return {
        "is_admin": mgr.is_admin(),
        "is_booster_active": mgr.is_booster_active(),
        "github_entries": mgr.get_current_github_entries(),
        "backup_count": len(mgr.list_backups()),
    }
