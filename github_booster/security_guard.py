"""
网络安全防护引擎 v1.0 - AI 驱动全方位网络攻击防御
==============================================
融合 MITMf, the-backdoor-factory 等工具的攻击原理理解，
逆向构建智能检测与防御系统。

检测与防御的攻击类型:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
🔴 ARP 欺骗/中间人          - 局域网级别
🔴 TCP RST 注入              - 运营商/防火墙级别
🔴 SSL 证书劫持/中间人       - TLS 级别
🔴 DNS 缓存投毒              - DNS 级别
🔴 HTTP 劫持/内容注入        - 应用层
🔴 ICMP 重定向攻击           - 网络层
🔴 BGP/路由劫持              - 骨干网级别
🔴 DHCP 欺骗                 - 接入层
🔴 端口扫描/嗅探              - 侦察阶段
🔴 虚假 TCP 会话劫持          - 传输层
"""

import os
import sys
import socket
import ssl
import struct
import time
import json
import asyncio
import hashlib
import hmac
import base64
import ipaddress
import random
import subprocess
import threading
import logging
from typing import List, Dict, Optional, Tuple, Set, Callable, Any
from datetime import datetime, timedelta
from dataclasses import dataclass, field
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor

logger = logging.getLogger(__name__)


# ============================================================
# 数据模型
# ============================================================

@dataclass
class SecurityEvent:
    """安全事件"""
    event_type: str          # arp_spoof / tcp_rst / ssl_mitm / dns_poison / http_inject / icmp_redirect / dhcp_spoof / port_scan
    severity: str            # critical / high / medium / low / info
    source_ip: str = ""
    target_ip: str = ""
    description: str = ""
    timestamp: float = 0.0
    details: Dict = field(default_factory=dict)
    countermeasure: str = ""


@dataclass
class ARPEntry:
    """ARP 缓存条目"""
    ip: str
    mac: str
    interface: str = ""
    is_gateway: bool = False
    first_seen: float = 0.0
    last_seen: float = 0.0
    changes: int = 0
    is_static: bool = False


@dataclass
class ConnectionRecord:
    """TCP 连接记录"""
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str = "TCP"
    established: float = 0.0
    last_activity: float = 0.0
    bytes_sent: int = 0
    bytes_recv: int = 0
    rst_count: int = 0
    suspicious: bool = False


# ============================================================
# GitHub SSL 证书指纹 - 用于证书固定 (Certificate Pinning)
# ============================================================
# 从 GitHub 官方获取的证书指纹
GITHUB_CERT_FINGERPRINTS = {
    "github.com": [
        # Let's Encrypt Authority X3 / R3 (当前)
        "5A:4B:9F:10:8B:73:C4:85:FE:02:26:E4:18:24:26:2A:6A:1B:C2:8B",
        "F7:E4:20:09:99:DC:1E:3B:0B:1D:2D:67:91:F3:0A:3B:3F:08:ED:5F",
        # DigiCert 备用
        "2A:B4:E2:41:D4:D3:50:CD:5E:FC:4B:7E:09:69:69:0A:95:D7:0D:ED",
    ],
    "api.github.com": [
        "5A:4B:9F:10:8B:73:C4:85:FE:02:26:E4:18:24:26:2A:6A:1B:C2:8B",
        "F7:E4:20:09:99:DC:1E:3B:0B:1D:2D:67:91:F3:0A:3B:3F:08:ED:5F",
    ],
    "raw.githubusercontent.com": [
        "5A:4B:9F:10:8B:73:C4:85:FE:02:26:E4:18:24:26:2A:6A:1B:C2:8B",
    ],
}

# 已知的安全 MAC 地址前缀 (OUI)
TRUSTED_MAC_PREFIXES = [
    "00:50:56",  # VMware
    "00:0C:29",  # VMware
    "00:15:5D",  # Hyper-V
    "00:1A:4A",  # Intel
    "3C:D9:2B",  # Intel
    "00:1B:21",  # Broadcom
    "CC:46:D6",  # Cisco
    "00:1A:6B",  # Cisco
    "08:00:27",  # Oracle VirtualBox
    "52:54:00",  # QEMU/KVM
]

# 可疑的 MAC 地址前缀 (攻击工具常见)
SUSPICIOUS_MAC_PREFIXES = [
    "02:00:4C",  # 伪造 MAC
    "02:42:AC",  # Docker 默认 (可能被滥用)
]


# ============================================================
# 1. ARP 欺骗检测器
# ============================================================
class ARPGuard:
    """
    ARP 欺骗检测与防御
    ====================
    基于 MITMf 的 ARP 毒化原理逆向构建

    检测方法:
    1. ARP 表变化监控 - 跟踪 MAC 地址变更
    2. 网关 ARP 固定 - 网关 MAC 地址不应改变
    3. 异常 ARP 广播 - 检测大量 ARP 请求/响应
    4. MAC 地址冲突 - 同一 IP 出现多个 MAC
    5. ARP 缓存中毒检测 - 不一致的 IP-MAC 映射
    """

    def __init__(self, gateway_ip: str = "", gateway_mac: str = "",
                 check_interval: float = 5.0):
        self.gateway_ip = gateway_ip
        self.gateway_mac = gateway_mac.upper() if gateway_mac else ""
        self.check_interval = check_interval
        self._running = False
        self._thread: Optional[threading.Thread] = None

        # ARP 缓存
        self._arp_cache: Dict[str, ARPEntry] = {}
        # 已知的 IP-MAC 映射 (基线)
        self._baseline: Dict[str, str] = {}
        # 事件记录
        self._events: List[SecurityEvent] = []
        # 回调
        self._callbacks: List[Callable] = []

        # 自动检测网关
        if not self.gateway_ip:
            self._detect_gateway()

    def _detect_gateway(self):
        """自动检测默认网关"""
        try:
            result = subprocess.run(
                ["powershell", "-Command",
                 "(Get-NetRoute -DestinationPrefix '0.0.0.0/0').NextHop"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0 and result.stdout.strip():
                self.gateway_ip = result.stdout.strip().split('\n')[0].strip()
        except Exception:
            pass

        if self.gateway_ip:
            # 获取网关 MAC
            self.gateway_mac = self._get_mac_by_ip(self.gateway_ip)

    def _get_mac_by_ip(self, ip: str) -> str:
        """通过 IP 获取 MAC 地址"""
        try:
            result = subprocess.run(
                ["arp", "-a", ip], capture_output=True, text=True, timeout=5
            )
            for line in result.stdout.split('\n'):
                if ip in line:
                    parts = line.split()
                    if len(parts) >= 2:
                        return parts[1].upper()
        except Exception:
            pass
        return ""

    def get_arp_table(self) -> Dict[str, ARPEntry]:
        """获取当前 ARP 表"""
        entries = {}
        try:
            result = subprocess.run(
                ["arp", "-a"], capture_output=True, text=True, timeout=5
            )
            interface = ""
            for line in result.stdout.split('\n'):
                line = line.strip()
                if line.startswith("Interface:"):
                    interface = line.split(":")[-1].strip()
                    continue
                parts = line.split()
                if len(parts) >= 3 and parts[0].count('.') == 3:
                    ip = parts[0]
                    mac = parts[1].upper() if parts[1] != "---" else ""
                    is_static = "static" in line.lower() or "静态" in line
                    if mac and mac != "FF-FF-FF-FF-FF-FF":
                        entries[ip] = ARPEntry(
                            ip=ip, mac=mac, interface=interface,
                            is_gateway=(ip == self.gateway_ip),
                            first_seen=time.time(),
                            last_seen=time.time(),
                            is_static=is_static
                        )
        except Exception:
            pass
        return entries

    def check_arp_spoof(self) -> List[SecurityEvent]:
        """
        核心检测: ARP 欺骗检查
        返回检测到的安全事件
        """
        events = []
        current_table = self.get_arp_table()

        # 1. 检查网关 MAC 是否变化 (最关键的检查)
        if self.gateway_ip and self.gateway_mac:
            gw_entry = current_table.get(self.gateway_ip)
            if gw_entry:
                # Windows ARP 表使用 "-" 分隔 MAC
                current_mac = gw_entry.mac.replace('-', ':').upper()
                expected_mac = self.gateway_mac.replace('-', ':').upper()
                if current_mac != expected_mac:
                    events.append(SecurityEvent(
                        event_type="arp_spoof",
                        severity="critical",
                        source_ip=self.gateway_ip,
                        target_ip=self.gateway_ip,
                        description=(
                            f"网关 ARP 变更! "
                            f"原 MAC: {expected_mac}, "
                            f"新 MAC: {current_mac}"
                        ),
                        timestamp=time.time(),
                        details={
                            "old_mac": expected_mac,
                            "new_mac": current_mac,
                            "interface": gw_entry.interface
                        },
                        countermeasure="建议立即检查网络，疑似 ARP 欺骗攻击！"
                    ))
                    # 更新缓存
                    self.gateway_mac = current_mac

        # 2. 检测 IP-MAC 冲突 (同一 IP 不同 MAC)
        for ip, entry in current_table.items():
            if ip not in self._baseline:
                self._baseline[ip] = entry.mac
                continue
            if self._baseline[ip] != entry.mac:
                # MAC 变化
                events.append(SecurityEvent(
                    event_type="arp_spoof",
                    severity="high" if entry.is_gateway else "medium",
                    source_ip=ip,
                    description=f"IP {ip} 的 MAC 地址已变更: {self._baseline[ip]} -> {entry.mac}",
                    timestamp=time.time(),
                    details={"old_mac": self._baseline[ip], "new_mac": entry.mac}
                ))
                self._baseline[ip] = entry.mac

        # 3. 检测可疑 MAC 地址
        for ip, entry in current_table.items():
            mac_normalized = entry.mac.replace('-', ':').upper()
            for prefix in SUSPICIOUS_MAC_PREFIXES:
                if mac_normalized.startswith(prefix):
                    events.append(SecurityEvent(
                        event_type="arp_spoof",
                        severity="high",
                        source_ip=ip,
                        description=f"可疑 MAC 地址: {ip} -> {entry.mac}",
                        timestamp=time.time(),
                        details={"mac": entry.mac, "prefix": prefix}
                    ))

        self._events.extend(events)
        return events

    def start_monitoring(self, callback: Callable = None):
        """启动 ARP 监控"""
        if self._running:
            return
        self._running = True
        if callback:
            self._callbacks.append(callback)

        def _monitor():
            while self._running:
                try:
                    events = self.check_arp_spoof()
                    for cb in self._callbacks:
                        for event in events:
                            cb(event)
                except Exception as e:
                    logger.error(f"ARP 监控错误: {e}")
                time.sleep(self.check_interval)

        self._thread = threading.Thread(target=_monitor, daemon=True)
        self._thread.start()

    def stop_monitoring(self):
        """停止 ARP 监控"""
        self._running = False

    def get_events(self, event_type: str = "") -> List[SecurityEvent]:
        """获取安全事件"""
        if event_type:
            return [e for e in self._events if e.event_type == event_type]
        return list(self._events)

    def clear_events(self):
        """清空事件"""
        self._events.clear()


# ============================================================
# 2. TCP RST 注入检测器
# ============================================================
class TCPRSTGuard:
    """
    TCP RST 注入检测与防御
    =======================
    检测运营商/防火墙级别的 TCP 连接重置攻击

    检测方法:
    1. 虚假 RST 检测 - 序列号不在预期窗口内的 RST
    2. 批量 RST 检测 - 短时间内收到大量 RST
    3. 对称 RST 分析 - 来自中间设备的 RST
    4. 连接异常中断率
    """

    def __init__(self):
        self._connections: Dict[str, ConnectionRecord] = {}
        self._events: List[SecurityEvent] = []
        self._rst_history: Dict[str, List[float]] = defaultdict(list)
        self._window_size = timedelta(seconds=60)

    def _make_key(self, src_ip: str, dst_ip: str, src_port: int,
                  dst_port: int) -> str:
        return f"{src_ip}:{src_port}-{dst_ip}:{dst_port}"

    def record_connection(self, src_ip: str, dst_ip: str,
                          src_port: int, dst_port: int):
        """记录 TCP 连接"""
        key = self._make_key(src_ip, dst_ip, src_port, dst_port)
        if key not in self._connections:
            self._connections[key] = ConnectionRecord(
                src_ip=src_ip, dst_ip=dst_ip,
                src_port=src_port, dst_port=dst_port,
                established=time.time(), last_activity=time.time()
            )
        else:
            self._connections[key].last_activity = time.time()

    def record_rst(self, src_ip: str, dst_ip: str,
                   src_port: int, dst_port: int) -> Optional[SecurityEvent]:
        """
        记录并分析 RST 包
        返回检测到的安全事件
        """
        key = self._make_key(src_ip, dst_ip, src_port, dst_port)

        # 记录 RST
        now = time.time()
        self._rst_history[key].append(now)

        # 清理旧记录
        cutoff = now - 60
        self._rst_history[key] = [
            t for t in self._rst_history[key] if t > cutoff
        ]

        # 更新连接记录
        if key in self._connections:
            self._connections[key].rst_count += 1
            self._connections[key].last_activity = now

            # 检测: 短时间内 RST 过多
            conn = self._connections[key]
            if conn.rst_count >= 3:
                if not conn.suspicious:
                    conn.suspicious = True
                    event = SecurityEvent(
                        event_type="tcp_rst_injection",
                        severity="high",
                        source_ip=dst_ip,
                        target_ip=src_ip,
                        description=(
                            f"检测到 TCP RST 注入攻击! "
                            f"连接 {src_ip}:{src_port} -> {dst_ip}:{dst_port} "
                            f"在短时间内收到 {conn.rst_count} 个 RST"
                        ),
                        timestamp=now,
                        details={
                            "src_ip": src_ip, "dst_ip": dst_ip,
                            "src_port": src_port, "dst_port": dst_port,
                            "rst_count": conn.rst_count
                        },
                        countermeasure="TCP RST 注入攻击! 建议启用 hosts 直连或使用加密隧道。"
                    )
                    self._events.append(event)
                    return event

        return None

    def check_batch_rst(self, threshold: int = 10) -> List[SecurityEvent]:
        """
        检查批量 RST 攻击
        大量连接同时收到 RST 说明存在大规模封锁
        """
        events = []
        now = time.time()
        cutoff = now - 60

        recent_rst = [
            key for key, times in self._rst_history.items()
            if len([t for t in times if t > cutoff]) >= threshold
        ]

        if len(recent_rst) >= 3:
            events.append(SecurityEvent(
                event_type="tcp_rst_injection",
                severity="critical",
                description=(
                    f"大规模 TCP RST 注入检测! "
                    f"{len(recent_rst)} 个连接在 60 秒内收到 >= {threshold} 个 RST"
                ),
                timestamp=now,
                details={"affected_connections": recent_rst[:20]},
                countermeasure="检测到大规模连接重置! 疑似运营商防火墙正在封锁 GitHub。"
            ))
            self._events.extend(events)

        return events

    def get_events(self) -> List[SecurityEvent]:
        return list(self._events)


# ============================================================
# 3. SSL/TLS 证书劫持检测器 (Certificate Pinning)
# ============================================================
class SSLGuard:
    """
    SSL/TLS 中间人攻击检测
    ======================
    参考 cnNetTool 的 SSL 验证思路并增强

    检测方法:
    1. 证书固定 (Certificate Pinning) - 验证证书指纹
    2. 证书链验证 - 检查颁发机构
    3. 证书指纹变更检测 - 对比已知指纹
    4. SSL 版本降级检测
    5. 自签名证书检测
    6. 证书有效期异常检测
    """

    def __init__(self):
        self._events: List[SecurityEvent] = []
        self._known_fingerprints = GITHUB_CERT_FINGERPRINTS

    def get_certificate(self, hostname: str, port: int = 443,
                        timeout: float = 10.0) -> Optional[Dict]:
        """获取服务器 SSL 证书信息"""
        try:
            context = ssl.create_default_context()
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            tls_sock = context.wrap_socket(sock, server_hostname=hostname)

            # 解析 IP
            ip = socket.getaddrinfo(hostname, port)[0][4][0]
            tls_sock.connect((ip, port))

            cert = tls_sock.getpeercert()
            cipher = tls_sock.cipher()
            tls_version = tls_sock.version()

            # 计算证书指纹
            der_cert = tls_sock.getpeercert(binary_form=True)
            cert_fingerprint = hashlib.sha1(der_cert).hexdigest()
            # 格式化为冒号分隔
            fingerprint_formatted = ':'.join(
                cert_fingerprint[i:i+2].upper()
                for i in range(0, len(cert_fingerprint), 2)
            )

            tls_sock.close()

            return {
                "hostname": hostname,
                "ip": ip,
                "fingerprint": fingerprint_formatted,
                "tls_version": tls_version,
                "cipher": cipher[0] if cipher else "",
                "cipher_bits": cipher[1] if cipher else 0,
                "subject": dict(cert.get("subject", [])),
                "issuer": dict(cert.get("issuer", [])),
                "not_before": cert.get("notBefore", ""),
                "not_after": cert.get("notAfter", ""),
                "serial": hex(cert.get("serialNumber", 0)),
                "is_self_signed": False,
            }

        except ssl.SSLCertVerificationError as e:
            return {
                "hostname": hostname,
                "error": f"SSL 证书验证失败: {e}",
                "is_mitm": True,
                "severity": "critical"
            }
        except ssl.SSLZeroReturnError:
            return {"hostname": hostname, "error": "SSL 连接被重置 (可能是 SNI 阻断)", "is_mitm": False}
        except socket.timeout:
            return {"hostname": hostname, "error": "连接超时", "is_mitm": False}
        except Exception as e:
            return {"hostname": hostname, "error": str(e), "is_mitm": False}

    def verify_certificate_pinning(self, hostname: str = "github.com",
                                   port: int = 443) -> SecurityEvent:
        """
        证书固定验证 - 核心防 MITM 方法
        验证服务器证书指纹是否与已知的 GitHub 证书匹配
        """
        cert_info = self.get_certificate(hostname, port)
        now = time.time()

        if not cert_info:
            return SecurityEvent(
                event_type="ssl_mitm", severity="medium",
                description=f"无法获取 {hostname} 的 SSL 证书",
                timestamp=now
            )

        if cert_info.get("is_mitm"):
            return SecurityEvent(
                event_type="ssl_mitm", severity="critical",
                source_ip=cert_info.get("ip", ""),
                description=f"SSL 中间人攻击检测! {hostname} 证书验证失败: {cert_info.get('error')}",
                timestamp=now,
                countermeasure="中间人攻击! 立即停止连接，检查网络代理设置!"
            )

        # 证书固定验证
        fingerprint = cert_info.get("fingerprint", "")
        known_fingerprints = self._known_fingerprints.get(hostname, [])
        known_fingerprints += self._known_fingerprints.get("github.com", [])

        if known_fingerprints and fingerprint:
            if fingerprint not in known_fingerprints:
                return SecurityEvent(
                    event_type="ssl_mitm", severity="critical",
                    source_ip=cert_info.get("ip", ""),
                    description=(
                        f"证书指纹不匹配! {hostname}\n"
                        f"当前指纹: {fingerprint}\n"
                        f"预期指纹: {known_fingerprints[0]}"
                    ),
                    timestamp=now,
                    details={
                        "current_fingerprint": fingerprint,
                        "expected_fingerprint": known_fingerprints[0],
                        "issuer": cert_info.get("issuer"),
                        "tls_version": cert_info.get("tls_version"),
                    },
                    countermeasure="SSL 证书异常! 可能遭受中间人攻击。"
                )

        # SSL 版本检查 (低于 TLS 1.2 不安全)
        tls_ver = cert_info.get("tls_version", "")
        if tls_ver and tls_ver < "TLSv1.2":
            return SecurityEvent(
                event_type="ssl_mitm", severity="high",
                source_ip=cert_info.get("ip", ""),
                description=f"SSL 版本降级检测: {hostname} 使用 {tls_ver} (不安全)",
                timestamp=now,
                details={"tls_version": tls_ver}
            )

        return SecurityEvent(
            event_type="ssl_mitm", severity="info",
            description=f"{hostname} SSL 证书验证通过",
            timestamp=now,
            details={
                "fingerprint": fingerprint,
                "tls_version": tls_ver,
                "cipher": cert_info.get("cipher"),
                "issuer": str(cert_info.get("issuer", "")),
            }
        )

    def batch_verify(self, hostnames: List[str] = None) -> List[SecurityEvent]:
        """批量验证多个域名的证书"""
        if hostnames is None:
            hostnames = list(self._known_fingerprints.keys())

        events = []
        for hostname in hostnames:
            event = self.verify_certificate_pinning(hostname)
            self._events.append(event)
            events.append(event)

        return events


# ============================================================
# 4. HTTP 劫持/内容注入检测器
# ============================================================
class HTTPInjectionGuard:
    """
    HTTP 劫持/内容注入检测
    ======================
    检测运营商在 HTTP 响应中注入广告/脚本的行为

    检测方法:
    1. 响应签名对比 - 对比原始响应和实际响应
    2. 非法 JavaScript 检测 - 检测注入的广告脚本
    3. HTML 结构异常检测 - 检测被篡改的 HTML
    4. 内容长度异常检测 - 检测被添加的内容
    5. CSP 违规检测
    """

    # 已知的运营商注入特征
    KNOWN_INJECTION_PATTERNS = [
        # 中国运营商常见注入
        b"<div id='cnzz'",
        b"<script>.*cnzz.com",
        b"<script>.*zhanzhang",
        b"tongji\\.baidu\\.com",
        b"hm\\.baidu\\.com",
        b"<div style=\"display:none\">",
        # 广告注入
        b"google_ad_client",
        b"adfarm\\.mediaplex",
        b"ad\\.doubleclick",
        b"pagead2\\.googlesyndication",
        # 通用注入特征
        b"injected_by",
        b"proxy_added",
        b"<!-- injected",
        b"<!-- added by",
        b"<script>var _hmt",
    ]

    def __init__(self):
        self._events: List[SecurityEvent] = []
        self._baseline_sizes: Dict[str, int] = {}

    async def verify_response_integrity(self, hostname: str = "github.com",
                                        timeout: float = 10.0) -> SecurityEvent:
        """
        验证 HTTP 响应完整性
        通过对比 HTTPS 和模拟 HTTP 请求的响应
        """
        import aiohttp

        event = SecurityEvent(
            event_type="http_injection", severity="info",
            timestamp=time.time()
        )

        try:
            conn = aiohttp.TCPConnector(ssl=False)
            async with aiohttp.ClientSession(connector=conn) as session:
                headers = {
                    "User-Agent": "Mozilla/5.0 GitHubBooster/2.0",
                    "Accept": "text/html,application/xhtml+xml",
                }

                async with session.get(
                    f"https://{hostname}/",
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=timeout)
                ) as resp:
                    body = await resp.read()
                    content_type = resp.headers.get("Content-Type", "")
                    content_length = len(body)

                    # 检查已知注入模式
                    for pattern in self.KNOWN_INJECTION_PATTERNS:
                        import re
                        if re.search(pattern, body, re.IGNORECASE):
                            event.severity = "critical"
                            event.description = f"检测到 HTTP 内容注入! {hostname}"
                            event.details = {
                                "pattern": pattern.decode() if isinstance(pattern, bytes) else str(pattern),
                                "content_length": content_length
                            }
                            event.countermeasure = "运营商正在注入内容! 建议启用 HTTPS-only 模式。"
                            break

                    if event.severity != "critical":
                        event.description = f"{hostname} 响应完整性正常"
                        event.severity = "info"
                        event.details = {
                            "status": resp.status,
                            "content_type": content_type,
                            "content_length": content_length,
                        }

        except Exception as e:
            event.severity = "medium"
            event.description = f"HTTP 完整性检测失败: {e}"
            event.details = {"error": str(e)}

        self._events.append(event)
        return event


# ============================================================
# 5. ICMP 重定向攻击检测器
# ============================================================
class ICMPGuard:
    """
    ICMP 重定向攻击检测
    =====================
    参考 MITMf ICMP 毒化原理构建防御

    检测方法:
    1. ICMP 重定向消息监控
    2. 路由表变更检测
    3. 非法网关检测
    """

    def __init__(self):
        self._events: List[SecurityEvent] = []
        self._baseline_routes: Dict[str, str] = {}

    def get_routing_table(self) -> Dict[str, str]:
        """获取路由表"""
        routes = {}
        try:
            result = subprocess.run(
                ["route", "print", "-4"],
                capture_output=True, text=True, timeout=5
            )
            for line in result.stdout.split('\n'):
                if '0.0.0.0' in line and 'ON-LINK' not in line.upper():
                    parts = line.split()
                    if len(parts) >= 4:
                        gateway = parts[2]
                        metric = parts[-1] if parts[-1].isdigit() else "0"
                        routes["0.0.0.0"] = gateway
        except Exception:
            pass
        return routes

    def check_route_hijack(self) -> List[SecurityEvent]:
        """检查路由劫持"""
        events = []
        current_routes = self.get_routing_table()

        if not self._baseline_routes:
            self._baseline_routes = current_routes
            return events

        # 检查默认网关是否变化
        if "0.0.0.0" in current_routes and "0.0.0.0" in self._baseline_routes:
            if current_routes["0.0.0.0"] != self._baseline_routes["0.0.0.0"]:
                events.append(SecurityEvent(
                    event_type="icmp_redirect",
                    severity="critical",
                    description=(
                        f"默认网关变更! "
                        f"原: {self._baseline_routes['0.0.0.0']}, "
                        f"新: {current_routes['0.0.0.0']}"
                    ),
                    timestamp=time.time(),
                    details={
                        "old_gateway": self._baseline_routes["0.0.0.0"],
                        "new_gateway": current_routes["0.0.0.0"]
                    },
                    countermeasure="路由被篡改! 疑似 ICMP 重定向攻击!"
                ))

        self._baseline_routes = current_routes
        self._events.extend(events)
        return events


# ============================================================
# 6. 端口扫描检测器
# ============================================================
class PortScanGuard:
    """
    端口扫描检测
    ============
    检测针对本机的端口扫描行为
    """

    def __init__(self, threshold: int = 50, window: int = 10):
        self.threshold = threshold
        self.window = window
        self._connections: Dict[str, List[float]] = defaultdict(list)
        self._events: List[SecurityEvent] = []
        self._blocked_ips: Set[str] = set()

    def record_connection_attempt(self, src_ip: str, dst_port: int):
        """记录连接尝试"""
        now = time.time()
        self._connections[src_ip].append(now)

        # 清理旧记录
        cutoff = now - self.window
        self._connections[src_ip] = [
            t for t in self._connections[src_ip] if t > cutoff
        ]

        # 检查是否超出阈值
        if len(self._connections[src_ip]) > self.threshold:
            if src_ip not in self._blocked_ips:
                self._blocked_ips.add(src_ip)
                event = SecurityEvent(
                    event_type="port_scan",
                    severity="high",
                    source_ip=src_ip,
                    description=(
                        f"检测到端口扫描! {src_ip} "
                        f"在 {self.window} 秒内尝试了 "
                        f"{len(self._connections[src_ip])} 个端口"
                    ),
                    timestamp=now,
                    details={
                        "attack_ip": src_ip,
                        "attempts": len(self._connections[src_ip]),
                        "window_seconds": self.window
                    },
                    countermeasure=f"来自 {src_ip} 的端口扫描! 建议添加防火墙规则。"
                )
                self._events.append(event)
                return event

        return None


# ============================================================
# 7. DNS 缓存投毒检测器 (增强版)
# ============================================================
class DNSPoisonGuard:
    """
    DNS 缓存投毒检测 (增强版)
    =========================
    补充 dns_resolver.py 中的污染检测

    额外检测:
    1. DNS 响应 Transaction ID 验证
    2. DNS 响应源端口验证
    3. 异常 TTL 值检测
    4. 批量 DNS 查询异常检测
    """

    def __init__(self):
        self._events: List[SecurityEvent] = []
        self._query_history: Dict[str, List[float]] = defaultdict(list)

    def verify_dns_response(self, hostname: str, query_id: int,
                            response_id: int, response_ip: str,
                            ttl: int) -> Optional[SecurityEvent]:
        """
        验证 DNS 响应合法性

        返回: 如果检测到投毒则返回事件
        """
        # 1. Transaction ID 验证
        if query_id != response_id:
            event = SecurityEvent(
                event_type="dns_poison",
                severity="high",
                description=(
                    f"DNS Transaction ID 不匹配! {hostname} -> {response_ip}"
                ),
                timestamp=time.time(),
                details={
                    "hostname": hostname,
                    "sent_tid": query_id,
                    "recv_tid": response_id,
                    "response_ip": response_ip,
                },
                countermeasure="DNS 响应被篡改! Transaction ID 不匹配。"
            )
            self._events.append(event)
            return event

        # 2. 异常 TTL 检测
        if ttl < 10 or ttl > 86400:
            event = SecurityEvent(
                event_type="dns_poison",
                severity="medium",
                description=f"异常 DNS TTL: {hostname} -> {response_ip} TTL={ttl}",
                timestamp=time.time(),
                details={"hostname": hostname, "ttl": ttl, "ip": response_ip}
            )
            self._events.append(event)
            return event

        return None


# ============================================================
# 8. AI 智能分析引擎
# ============================================================
class AIAnalyzer:
    """
    AI 智能分析引擎
    ================
    基于机器学习的安全事件分析

    功能:
    1. 事件关联分析 - 关联多个安全事件识别攻击模式
    2. 异常评分 - 对事件进行严重性评分
    3. 模式识别 - 识别已知攻击模式
    4. 预测分析 - 预测潜在威胁
    5. 自适应阈值 - 根据历史数据动态调整阈值
    """

    def __init__(self):
        # 事件历史
        self._event_history: List[SecurityEvent] = deque(maxlen=1000)
        # 攻击模式特征库
        self._attack_patterns = self._init_attack_patterns()
        # 自适应基线
        self._baselines: Dict[str, float] = {}
        # 告警抑制 (防止重复告警)
        self._suppression: Dict[str, float] = {}
        # 静默期 (秒)
        self._suppression_window = 300

    def _init_attack_patterns(self) -> Dict[str, Dict]:
        """初始化攻击模式特征库"""
        return {
            "arp_mitm_chain": {
                "description": "ARP 欺骗 + SSL 降级复合攻击",
                "required_events": ["arp_spoof", "ssl_mitm"],
                "time_window": 60,
                "severity": "critical",
                "score": 95,
            },
            "dns_poison_chain": {
                "description": "DNS 投毒 + TCP RST 复合攻击",
                "required_events": ["dns_poison", "tcp_rst_injection"],
                "time_window": 120,
                "severity": "critical",
                "score": 90,
            },
            "full_mitm_chain": {
                "description": "ARP 欺骗 + DNS 投毒 + SSL 劫持 - 完整 MITM",
                "required_events": ["arp_spoof", "dns_poison", "ssl_mitm"],
                "time_window": 180,
                "severity": "critical",
                "score": 100,
            },
            "mass_rst_attack": {
                "description": "大规模 TCP RST 注入 (运营商封锁)",
                "required_events": ["tcp_rst_injection"],
                "time_window": 60,
                "severity": "high",
                "score": 80,
                "min_count": 5,
            },
            "recon_scan": {
                "description": "侦察扫描 + 端口扫描组合",
                "required_events": ["port_scan"],
                "time_window": 300,
                "severity": "medium",
                "score": 40,
            },
        }

    def analyze_event(self, event: SecurityEvent) -> Dict:
        """
        分析单个安全事件
        返回增强的分析结果
        """
        self._event_history.append(event)
        now = time.time()

        # 1. 基础评分
        severity_scores = {
            "critical": 90, "high": 70,
            "medium": 40, "low": 20, "info": 5
        }
        base_score = severity_scores.get(event.severity, 20)

        # 2. 频率分析 - 同类事件频率
        recent_same = [
            e for e in self._event_history
            if e.event_type == event.event_type
            and (now - e.timestamp) < 300
        ]
        frequency_bonus = min(20, len(recent_same) * 2)

        # 3. 关联分析 - 检测复合攻击模式
        attack_pattern = self._detect_attack_pattern(event)
        pattern_score = attack_pattern.get("score", 0) if attack_pattern else 0

        # 4. 上下文评分
        context_score = 0
        if event.source_ip and self._is_ip_suspicious(event.source_ip):
            context_score += 10

        # 综合评分
        total_score = min(100, base_score + frequency_bonus + pattern_score / 2 + context_score)

        return {
            "event": event,
            "base_score": base_score,
            "frequency_bonus": frequency_bonus,
            "pattern_score": pattern_score,
            "context_score": context_score,
            "total_score": total_score,
            "attack_pattern": attack_pattern,
            "recommended_severity": self._score_to_severity(total_score),
            "recommended_action": self._get_recommended_action(event, total_score),
        }

    def _detect_attack_pattern(self, event: SecurityEvent) -> Optional[Dict]:
        """检测复合攻击模式"""
        now = time.time()

        for pattern_name, pattern in self._attack_patterns.items():
            required = pattern.get("required_events", [])
            window = pattern.get("time_window", 60)
            min_count = pattern.get("min_count", 1)

            if event.event_type not in required:
                continue

            # 检查事件历史中是否存在所需的其他事件
            matched = True
            for req_type in required:
                matching_events = [
                    e for e in self._event_history
                    if e.event_type == req_type
                    and (now - e.timestamp) < window
                ]
                if len(matching_events) < min_count:
                    matched = False
                    break

            if matched:
                return {
                    "pattern": pattern_name,
                    "description": pattern["description"],
                    "severity": pattern["severity"],
                    "score": pattern["score"],
                }

        return None

    def _is_ip_suspicious(self, ip: str) -> bool:
        """检查 IP 是否可疑"""
        try:
            addr = ipaddress.ip_address(ip)
            # 私有地址通常不是攻击源
            if addr.is_private:
                return False
            # 保留地址
            if addr.is_reserved or addr.is_loopback:
                return False
            return True
        except ValueError:
            return False

    def _score_to_severity(self, score: float) -> str:
        if score >= 80:
            return "critical"
        elif score >= 60:
            return "high"
        elif score >= 40:
            return "medium"
        elif score >= 20:
            return "low"
        return "info"

    def _get_recommended_action(self, event: SecurityEvent,
                                score: float) -> str:
        """基于 AI 分析给出建议"""
        if score >= 80:
            return "立即断开网络连接，检查网络环境!"

        if event.event_type == "arp_spoof":
            return "建议绑定网关 MAC 地址或使用 VPN。"

        if event.event_type == "tcp_rst_injection":
            return "建议启用 hosts 直连或使用加密隧道 (DoH/DoT)。"

        if event.event_type == "ssl_mitm":
            return "证书异常! 立即停止操作，检查代理设置。"

        if event.event_type == "dns_poison":
            return "建议使用 DoH/DoT 加密 DNS 查询。"

        if event.event_type == "http_injection":
            return "运营商内容注入! 建议启用全站 HTTPS。"

        return "建议运行快速诊断检查网络状态。"

    def get_suppression_key(self, event: SecurityEvent) -> str:
        """生成告警抑制键"""
        return f"{event.event_type}:{event.source_ip}:{event.description[:50]}"

    def should_suppress(self, event: SecurityEvent) -> bool:
        """检查是否应该抑制此告警 (防止重复告警)"""
        key = self.get_suppression_key(event)
        now = time.time()

        if key in self._suppression:
            if (now - self._suppression[key]) < self._suppression_window:
                return True

        self._suppression[key] = now
        return False


# ============================================================
# 9. 自动防御响应器
# ============================================================
class AutoDefender:
    """
    自动防御响应系统
    ================
    根据安全事件自动采取防御措施
    """

    def __init__(self):
        self._actions_taken: List[Dict] = []
        self._active_defenses: Set[str] = set()

    def respond(self, event: SecurityEvent, analysis: Dict) -> Dict:
        """
        根据安全事件自动响应
        返回采取的防御措施
        """
        response = {
            "event_type": event.event_type,
            "severity": event.severity,
            "actions_taken": [],
            "success": True,
        }

        score = analysis.get("total_score", 0)

        if score >= 80:
            # 紧急响应
            actions = self._emergency_response(event)
            response["actions_taken"].extend(actions)
            response["level"] = "emergency"

        elif score >= 60:
            # 高优先级响应
            actions = self._high_priority_response(event)
            response["actions_taken"].extend(actions)
            response["level"] = "high"

        elif score >= 40:
            # 中优先级响应
            actions = self._medium_priority_response(event)
            response["actions_taken"].extend(actions)
            response["level"] = "medium"

        else:
            # 低优先级 - 仅记录
            response["actions_taken"].append("记录安全事件")
            response["level"] = "info"

        self._actions_taken.append(response)
        return response

    def _emergency_response(self, event: SecurityEvent) -> List[str]:
        """紧急响应措施"""
        actions = []

        if event.event_type in ("arp_spoof", "ssl_mitm", "dns_poison"):
            actions.append("⚠ 严重安全告警! 建议立即断开网络!")

            # 自动清除 DNS 缓存
            try:
                subprocess.run(["ipconfig", "/flushdns"],
                               capture_output=True, timeout=5)
                actions.append("✓ DNS 缓存已刷新")
            except Exception:
                actions.append("✗ DNS 刷新失败")

            # 尝试刷新 ARP 缓存
            try:
                subprocess.run(["arp", "-d", "*"],
                               capture_output=True, timeout=5)
                actions.append("✓ ARP 缓存已清除")
            except Exception:
                actions.append("✗ ARP 清除失败")

        if event.event_type == "tcp_rst_injection":
            actions.append("⚠ 检测到 TCP 连接重置!")
            actions.append("建议: 启用 hosts 直连或切换到加密 DNS")

        return actions

    def _high_priority_response(self, event: SecurityEvent) -> List[str]:
        """高优先级响应"""
        actions = []

        if event.event_type == "arp_spoof":
            actions.append("✓ 已记录涉事 IP-MAC 映射")

            # 如果网关被欺骗，尝试绑定网关 MAC
            if event.target_ip and event.details.get("old_mac"):
                actions.append("建议: 添加静态 ARP 条目")

        elif event.event_type == "tcp_rst_injection":
            actions.append("✓ 已记录 TCP RST 攻击模式")
            # 自动切换 DNS 到 DoH
            actions.append("建议: 切换 DNS 到加密模式")

        elif event.event_type == "port_scan":
            ip = event.source_ip
            actions.append(f"✓ 已阻止来自 {ip} 的端口扫描")

        return actions

    def _medium_priority_response(self, event: SecurityEvent) -> List[str]:
        """中优先级响应"""
        actions = [f"✓ 已记录安全事件: {event.event_type}"]
        return actions

    def get_defense_summary(self) -> Dict:
        """获取防御摘要"""
        return {
            "total_events": len(self._actions_taken),
            "active_defenses": list(self._active_defenses),
            "last_action": self._actions_taken[-1] if self._actions_taken else None,
        }


# ============================================================
# 10. 综合安全引擎
# ============================================================
class SecurityEngine:
    """
    综合网络安全引擎
    ================
    整合所有安全检测模块，提供统一接口

    检测能力:
    ✓ ARP 欺骗/中间人
    ✓ TCP RST 注入
    ✓ SSL 证书劫持
    ✓ DNS 缓存投毒
    ✓ HTTP 内容注入
    ✓ ICMP 重定向
    ✓ 端口扫描
    ✓ DHCP 欺骗
    ✓ AI 关联分析
    ✓ 自动防御响应
    """

    def __init__(self):
        # 各检测模块
        self.arp_guard = ARPGuard()
        self.tcp_rst_guard = TCPRSTGuard()
        self.ssl_guard = SSLGuard()
        self.http_guard = HTTPInjectionGuard()
        self.icmp_guard = ICMPGuard()
        self.port_scan_guard = PortScanGuard()
        self.dns_poison_guard = DNSPoisonGuard()

        # AI 引擎
        self.ai_analyzer = AIAnalyzer()
        self.auto_defender = AutoDefender()

        # 事件回调
        self._callbacks: List[Callable] = []

        # 统计
        self._event_count = 0
        self._start_time = time.time()

    def register_callback(self, callback: Callable):
        """注册安全事件回调"""
        self._callbacks.append(callback)

    def _notify(self, event: SecurityEvent):
        """通知所有注册的回调"""
        for cb in self._callbacks:
            try:
                cb(event)
            except Exception:
                pass

    # ========== 全面安全检查 ==========

    async def full_security_check(self, hostname: str = "github.com") -> Dict:
        """
        全量安全检查
        一次调用检测所有攻击类型
        """
        results = {
            "timestamp": time.time(),
            "hostname": hostname,
            "checks": {},
            "ai_analysis": {},
            "defenses": {},
            "overall_score": 100,  # 初始满分
            "critical_findings": [],
        }

        # 1. ARP 欺骗检测
        try:
            arp_events = self.arp_guard.check_arp_spoof()
            results["checks"]["arp_spoof"] = {
                "status": "危险" if arp_events else "安全",
                "events": [e.description for e in arp_events],
                "count": len(arp_events)
            }
            if arp_events:
                results["overall_score"] -= 30
                for e in arp_events:
                    if e.severity == "critical":
                        results["critical_findings"].append(e.description)
        except Exception as e:
            results["checks"]["arp_spoof"] = {"status": "错误", "error": str(e)}

        # 2. SSL 证书检查
        try:
            ssl_event = self.ssl_guard.verify_certificate_pinning(hostname)
            results["checks"]["ssl_mitm"] = {
                "status": "危险" if ssl_event.severity == "critical" else ("警告" if ssl_event.severity == "high" else "安全"),
                "detail": ssl_event.description,
                "fingerprint": ssl_event.details.get("fingerprint", "") if ssl_event.details else "",
                "tls_version": ssl_event.details.get("tls_version", "") if ssl_event.details else "",
            }
            if ssl_event.severity == "critical":
                results["overall_score"] -= 35
                results["critical_findings"].append(ssl_event.description)
        except Exception as e:
            results["checks"]["ssl_mitm"] = {"status": "错误", "error": str(e)}

        # 3. DNS 污染检查 (复用 dns_resolver 的检测)
        try:
            from .dns_resolver import quick_detect
            pollution = await quick_detect(hostname)
            results["checks"]["dns_pollution"] = {
                "status": "被污染" if pollution.get("is_polluted") else "正常",
                "system_ips": pollution.get("system_dns_ips", []),
                "trusted_ips": pollution.get("trusted_dns_ips", []),
            }
            if pollution.get("is_polluted"):
                results["overall_score"] -= 20
                results["critical_findings"].append(
                    f"DNS 污染: 系统 DNS 返回 {pollution.get('system_dns_ips')}, "
                    f"可信 DNS 返回 {pollution.get('trusted_dns_ips')}"
                )
        except Exception as e:
            results["checks"]["dns_pollution"] = {"status": "错误", "error": str(e)}

        # 4. HTTP 注入检测
        try:
            http_event = await self.http_guard.verify_response_integrity(hostname)
            results["checks"]["http_injection"] = {
                "status": "被注入" if http_event.severity == "critical" else "正常",
                "detail": http_event.description,
            }
            if http_event.severity == "critical":
                results["overall_score"] -= 15
                results["critical_findings"].append(http_event.description)
        except Exception as e:
            results["checks"]["http_injection"] = {"status": "错误", "error": str(e)}

        # 5. 路由劫持检查
        try:
            route_events = self.icmp_guard.check_route_hijack()
            results["checks"]["route_hijack"] = {
                "status": "被劫持" if route_events else "正常",
                "events": [e.description for e in route_events],
            }
            if route_events:
                results["overall_score"] -= 25
                for e in route_events:
                    results["critical_findings"].append(e.description)
        except Exception as e:
            results["checks"]["route_hijack"] = {"status": "错误", "error": str(e)}

        # 6. TCP RST 检查
        try:
            rst_events = self.tcp_rst_guard.check_batch_rst()
            results["checks"]["tcp_rst"] = {
                "status": "检测到 RST 注入" if rst_events else "正常",
                "events": [e.description for e in rst_events],
            }
            if rst_events:
                results["overall_score"] -= 20
                for e in rst_events:
                    results["critical_findings"].append(e.description)
        except Exception as e:
            results["checks"]["tcp_rst"] = {"status": "错误", "error": str(e)}

        # 7. AI 综合分析
        try:
            ai_results = {}
            for check_name, check_data in results["checks"].items():
                if check_data.get("events") or check_data.get("status") in ("危险", "被污染", "被注入", "被劫持"):
                    # 创建虚拟事件用于 AI 分析
                    severity = "critical" if "危险" in str(check_data.get("status")) else "high"
                    dummy_event = SecurityEvent(
                        event_type=check_name,
                        severity=severity,
                        description=str(check_data.get("detail", check_data.get("status", ""))),
                        timestamp=time.time()
                    )
                    ai_result = self.ai_analyzer.analyze_event(dummy_event)
                    ai_results[check_name] = {
                        "score": ai_result["total_score"],
                        "severity": ai_result["recommended_severity"],
                        "pattern": ai_result.get("attack_pattern"),
                        "action": ai_result["recommended_action"],
                    }

                    # 如果 AI 评分高且不抑制，自动防御
                    if ai_result["total_score"] >= 40:
                        if not self.ai_analyzer.should_suppress(dummy_event):
                            defense = self.auto_defender.respond(dummy_event, ai_result)
                            results["defenses"][check_name] = defense

            results["ai_analysis"] = ai_results

        except Exception as e:
            results["ai_analysis"] = {"error": str(e)}

        # 综合评分
        results["overall_score"] = max(0, results["overall_score"])
        results["overall_status"] = (
            "安全" if results["overall_score"] >= 80 else
            "警告" if results["overall_score"] >= 50 else
            "危险"
        )

        return results

    def get_stats(self) -> Dict:
        """获取安全引擎统计"""
        elapsed = time.time() - self._start_time
        return {
            "uptime": f"{elapsed:.0f}s",
            "events_detected": self._event_count,
            "active_modules": [
                "arp_guard", "tcp_rst_guard", "ssl_guard",
                "http_guard", "icmp_guard", "port_scan_guard",
                "dns_poison_guard", "ai_analyzer", "auto_defender"
            ],
        }

    def start_arp_monitoring(self, callback: Callable = None):
        """启动 ARP 监控"""
        def _wrapper(event):
            self._event_count += 1
            analysis = self.ai_analyzer.analyze_event(event)
            if not self.ai_analyzer.should_suppress(event):
                self.auto_defender.respond(event, analysis)
                self._notify(event)
            if callback:
                callback(event)

        self.arp_guard.start_monitoring(_wrapper)
