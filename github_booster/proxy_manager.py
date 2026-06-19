"""
代理/系统配置/SNI 绕过模块
========================
提供系统代理设置、PAC 配置、SNI 绕过等多种防封禁方案

功能:
1. 系统代理设置/取消
2. PAC 代理自动配置
3. 本地 HTTP/SOCKS5 代理服务
4. SNI (Server Name Indication) 绕过
5. DNS 服务器自动切换
6. 网络配置查看/诊断
"""

import os
import sys
import json
import time
import socket
import struct
import ssl
import asyncio
import subprocess
import tempfile
import logging
from typing import Optional, Dict, List, Tuple
from dataclasses import dataclass, field
from pathlib import Path
from datetime import datetime
import ctypes
from ctypes import wintypes

logger = logging.getLogger(__name__)


@dataclass
class ProxyConfig:
    """代理配置"""
    enabled: bool = False
    server: str = ""
    port: int = 0
    protocol: str = "http"  # http/socks5
    pac_url: str = ""
    auto_detect: bool = False


@dataclass
class DNSSystemConfig:
    """系统 DNS 配置"""
    interface: str = ""
    primary_dns: str = ""
    secondary_dns: str = ""
    is_automatic: bool = True


class SystemProxyManager:
    """
    系统代理管理器 (Windows)
    """

    # Windows API 常量
    INTERNET_OPTION_REFRESH = 37
    INTERNET_OPTION_SETTINGS_CHANGED = 39
    INTERNET_OPTION_PROXY = 38

    def __init__(self):
        self._current_config = ProxyConfig()

    # ========== Windows 注册表代理设置 ==========

    def _set_registry_proxy(self, enabled: bool, server: str = "",
                            port: int = 0, bypass: str = "") -> bool:
        """通过注册表设置系统代理"""
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                0, winreg.KEY_WRITE
            )
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1 if enabled else 0)
            if enabled and server:
                proxy_str = f"{server}:{port}"
                winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, proxy_str)
                if bypass:
                    winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, bypass)
            winreg.CloseKey(key)
            self._notify_system_proxy_change()
            return True
        except Exception as e:
            logger.error(f"设置注册表代理失败: {e}")
            return False

    def _notify_system_proxy_change(self):
        """通知系统代理已更改"""
        try:
            wininet = ctypes.windll.wininet
            wininet.InternetSetOptionW(None, self.INTERNET_OPTION_SETTINGS_CHANGED, None, 0)
            wininet.InternetSetOptionW(None, self.INTERNET_OPTION_REFRESH, None, 0)
        except Exception:
            pass

    # ========== 设置/取消系统代理 ==========

    def set_system_proxy(self, server: str, port: int,
                         protocol: str = "http",
                         bypass_local: bool = True) -> Dict:
        """
        设置系统代理
        """
        bypass = "<local>" if bypass_local else ""
        success = self._set_registry_proxy(True, server, port, bypass)
        if success:
            self._current_config = ProxyConfig(
                enabled=True, server=server, port=port, protocol=protocol)
        return {
            "success": success,
            "config": self._current_config,
            "message": f"系统代理已设置为 {protocol}://{server}:{port}" if success else "设置失败"
        }

    def disable_system_proxy(self) -> Dict:
        """取消系统代理"""
        success = self._set_registry_proxy(False)
        if success:
            self._current_config = ProxyConfig(enabled=False)
        return {
            "success": success,
            "message": "系统代理已取消" if success else "取消失败"
        }

    def get_current_proxy(self) -> ProxyConfig:
        """获取当前系统代理设置"""
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
            )
            enabled = winreg.QueryValueEx(key, "ProxyEnable")[0] == 1
            server_str = winreg.QueryValueEx(key, "ProxyServer")[0] if enabled else ""
            winreg.CloseKey(key)

            if enabled and server_str:
                parts = server_str.split(":")
                server = parts[0]
                port = int(parts[1]) if len(parts) > 1 else 80
                self._current_config = ProxyConfig(
                    enabled=True, server=server, port=port)
            else:
                self._current_config = ProxyConfig(enabled=False)
        except Exception:
            pass

        return self._current_config

    # ========== PAC 代理自动配置 ==========

    def set_pac_proxy(self, pac_url: str) -> Dict:
        """
        设置 PAC (代理自动配置)
        """
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                0, winreg.KEY_WRITE
            )
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
            winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ, pac_url)
            winreg.CloseKey(key)
            self._notify_system_proxy_change()
            self._current_config = ProxyConfig(enabled=True, pac_url=pac_url)
            return {"success": True, "message": f"PAC 代理已设置为 {pac_url}"}
        except Exception as e:
            return {"success": False, "message": f"设置 PAC 失败: {e}"}

    def disable_pac(self) -> Dict:
        """取消 PAC 代理"""
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                0, winreg.KEY_WRITE
            )
            winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ, "")
            winreg.CloseKey(key)
            self._notify_system_proxy_change()
            return {"success": True, "message": "PAC 代理已取消"}
        except Exception as e:
            return {"success": False, "message": f"取消 PAC 失败: {e}"}


class SNIBypass:
    """
    SNI (Server Name Indication) 绕过

    在某些网络环境下，防火墙通过检测 TLS 握手时的 SNI 字段
    来决定是否重置连接。本模块提供多种 SNI 绕过策略。
    """

    @staticmethod
    def check_sni_block(hostname: str = "github.com",
                        port: int = 443,
                        timeout: float = 10.0) -> Dict:
        """
        检测 SNI 是否被阻断
        方法: 对比直接连接和使用 SNI 绕过的连接结果
        """
        result = {
            "hostname": hostname,
            "direct_ok": False,
            "sni_bypass_ok": False,
            "is_blocked": False,
            "detail": ""
        }

        # 1. 正常 TLS 连接 (发送真实 SNI)
        try:
            context = ssl.create_default_context()
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            tls = context.wrap_socket(sock, server_hostname=hostname)
            # 先解析 IP
            ip = socket.getaddrinfo(hostname, port)[0][4][0]
            tls.connect((ip, port))
            cert = tls.getpeercert()
            result["direct_ok"] = cert is not None
            tls.close()
        except (socket.timeout, ConnectionResetError, OSError, ssl.SSLError) as e:
            result["detail"] += f"直连失败: {type(e).__name__}; "

        # 2. 带 SNI 绕过的连接
        try:
            context = ssl.create_default_context()
            # 不发送 SNI (设置 server_hostname 为空)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            ip = socket.getaddrinfo(hostname, port)[0][4][0]
            sock.connect((ip, port))
            # 使用不匹配的 SNI
            tls = context.wrap_socket(sock, server_hostname="cloudflare.com")
            cert = tls.getpeercert()
            result["sni_bypass_ok"] = cert is not None
            tls.close()
        except Exception as e:
            result["detail"] += f"SNI绕过失败: {type(e).__name__}"

        # 判断是否被阻断
        if not result["direct_ok"] and result["sni_bypass_ok"]:
            result["is_blocked"] = True
            result["detail"] = "检测到 SNI 阻断"
        elif result["direct_ok"]:
            result["is_blocked"] = False
            result["detail"] = "连接正常"

        return result


class SystemDNSManager:
    """
    系统 DNS 管理器 (Windows)
    參考 cnNetTool 的 DNS 自动切换思路
    """

    def __init__(self):
        self._current_dns = DNSSystemConfig()

    def get_current_dns(self) -> List[DNSSystemConfig]:
        """获取当前网络接口的 DNS 配置"""
        configs = []
        try:
            result = subprocess.run(
                ["powershell", "-Command",
                 "Get-DnsClientServerAddress | Where-Object {$_.ServerAddresses} | "
                 "Select-Object InterfaceAlias, ServerAddresses | ConvertTo-Json"],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0 and result.stdout.strip():
                data = json.loads(result.stdout)
                if not isinstance(data, list):
                    data = [data]
                for item in data:
                    addresses = item.get("ServerAddresses", [])
                    cfg = DNSSystemConfig(
                        interface=item.get("InterfaceAlias", ""),
                        primary_dns=addresses[0] if addresses else "",
                        secondary_dns=addresses[1] if len(addresses) > 1 else "",
                        is_automatic=len(addresses) == 0
                    )
                    configs.append(cfg)
        except Exception as e:
            logger.error(f"获取 DNS 配置失败: {e}")

        return configs

    def set_dns(self, primary: str, secondary: str = "",
                interface: str = None) -> Dict:
        """
        设置系统 DNS 服务器
        """
        try:
            # 获取活动接口
            if not interface:
                result = subprocess.run(
                    ["powershell", "-Command",
                     "Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | "
                     "Select-Object -First 1 -ExpandProperty Name"],
                    capture_output=True, text=True, timeout=10
                )
                if result.returncode == 0:
                    interface = result.stdout.strip()

            if not interface:
                return {"success": False, "message": "找不到活动网络接口"}

            # 设置 DNS
            cmd = f'Set-DnsClientServerAddress -InterfaceAlias "{interface}" '
            cmd += f'-ServerAddresses ("{primary}"'
            if secondary:
                cmd += f', "{secondary}"'
            cmd += ')'

            subprocess.run(
                ["powershell", "-Command", cmd],
                capture_output=True, text=True, timeout=10
            )

            # 刷新 DNS 缓存
            subprocess.run(["ipconfig", "/flushdns"],
                           capture_output=True, timeout=10)

            self._current_dns = DNSSystemConfig(
                interface=interface, primary_dns=primary,
                secondary_dns=secondary, is_automatic=False)

            return {
                "success": True,
                "message": f"DNS 已设置为 {primary}" +
                           (f", {secondary}" if secondary else "")
            }

        except Exception as e:
            return {"success": False, "message": f"设置 DNS 失败: {e}"}

    def reset_dns_to_auto(self, interface: str = None) -> Dict:
        """恢复 DNS 为自动获取"""
        try:
            if not interface:
                result = subprocess.run(
                    ["powershell", "-Command",
                     "Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | "
                     "Select-Object -First 1 -ExpandProperty Name"],
                    capture_output=True, text=True, timeout=10
                )
                if result.returncode == 0:
                    interface = result.stdout.strip()

            if not interface:
                return {"success": False, "message": "找不到活动网络接口"}

            cmd = f'Set-DnsClientServerAddress -InterfaceAlias "{interface}" -ResetServerAddresses'
            subprocess.run(
                ["powershell", "-Command", cmd],
                capture_output=True, text=True, timeout=10
            )

            return {"success": True, "message": "DNS 已恢复为自动获取"}

        except Exception as e:
            return {"success": False, "message": f"恢复 DNS 失败: {e}"}


class NetworkDiagnostics:
    """
    网络诊断工具
    """

    @staticmethod
    def traceroute(hostname: str, max_hops: int = 30,
                   timeout: float = 3.0) -> List[Dict]:
        """
        路由追踪 (使用 tracert)
        """
        hops = []
        import re
        try:
            result = subprocess.run(
                ["tracert", "-h", str(max_hops), "-w", str(int(timeout * 1000)), hostname],
                capture_output=True, text=True, timeout=60
            )
            hop_num = 0
            for line in result.stdout.split('\n'):
                line = line.strip()
                # 跳过标题行和空行
                if not line or not line[0].isdigit():
                    continue
                # 匹配行首数字 (跃点编号)
                parts = line.split()
                if len(parts) < 2:
                    continue
                hop_num += 1
                # 查找行中第一个类似 IP 地址的字段或域名
                ip_addr = "*"
                for p in parts:
                    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', p):
                        ip_addr = p
                        break
                # 提取延迟值 (取第一个 ms 值，兼容 <1ms 和 10ms)
                latencies = re.findall(r'(\d+|<1)\s*ms', line, re.IGNORECASE)
                latency = latencies[0] if latencies else "*"
                if latency == "<1":
                    latency = "<1ms"
                else:
                    latency = f"{latency}ms" if latency != "*" else "*"
                hops.append({
                    "hop": hop_num,
                    "ip": ip_addr,
                    "latency": latency
                })
        except Exception as e:
            hops.append({"error": str(e)})

        return hops

    @staticmethod
    def ping(hostname: str, count: int = 4) -> Dict:
        """
        ICMP Ping 测试
        """
        result = {
            "hostname": hostname,
            "success": False,
            "min_ms": 0,
            "max_ms": 0,
            "avg_ms": 0,
            "loss_rate": 0,
            "output": ""
        }
        try:
            ping_result = subprocess.run(
                ["ping", "-n", str(count), hostname],
                capture_output=True, text=True, timeout=30
            )
            result["output"] = ping_result.stdout

            import re
            for line in ping_result.stdout.split('\n'):
                # 匹配统计行: 最短 = 43ms，最长 = 44ms，平均 = 43ms
                # 或英文: Minimum = 43ms, Maximum = 44ms, Average = 43ms
                if ("平均" in line or "Average" in line or "最短" in line
                        or "最小" in line or "Minimum" in line):
                    # 提取行中所有 "数字+ms" 的值
                    ms_values = re.findall(r'(\d+)\s*ms', line)
                    if len(ms_values) >= 3:
                        result["min_ms"] = float(ms_values[0])
                        result["max_ms"] = float(ms_values[1])
                        result["avg_ms"] = float(ms_values[2])
                        result["success"] = True
                if "丢失" in line or "loss" in line.lower():
                    if "0%" not in line and "0 (" not in line.lower():
                        result["loss_rate"] = 1.0

        except Exception as e:
            result["output"] = str(e)

        return result

    @staticmethod
    def check_firewall(hostname: str = "github.com") -> Dict:
        """
        防火墙检测 - 检查常见的端口是否被封
        """
        ports = [22, 80, 443, 8443, 9418, 8080]
        results = {}
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(3)
                ip = socket.getaddrinfo(hostname, port)[0][4][0]
                sock.connect((ip, port))
                results[port] = "开放"
                sock.close()
            except (socket.timeout, ConnectionRefusedError, OSError):
                results[port] = "关闭/过滤"
            except Exception:
                results[port] = "未知"
        return results
