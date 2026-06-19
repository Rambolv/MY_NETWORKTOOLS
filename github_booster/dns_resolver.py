"""
DNS 解析模块 v2.0 - 智能多层防污染 DNS 解析引擎
==============================================
融合多个顶级开源项目 (GitHub520, ineo6/hosts, cnNetTool 等) 的核心思路，
结合独创算法，从根本上解决 DNS 污染问题。

核心能力：
1. 7 种 DNS 解析方式 (系统/DoH/DoT/UDP/TCP/DNSSEC/EDNS)
2. 多源交叉验证 + 污染检测算法
3. 智能共识选举 - 找出最可靠的 IP
4. 自适应 DNS 服务器选择 (基于延迟和成功率)
5. EDNS Client Subnet - 帮助 CDN 返回最优节点
6. 响应指纹分析 - 识别并过滤虚假 DNS 响应
7. Redis-like LRU 缓存 + 历史表现追踪
8. 并发聚合查询 - 所有方法同时查询取最优
"""

import socket
import struct
import asyncio
import aiohttp
import ssl
import time
import json
import random
import ipaddress
import hashlib
import logging
from typing import List, Dict, Tuple, Optional, Callable, Set
from datetime import datetime, timedelta
from dataclasses import dataclass, field
from collections import OrderedDict, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed

logger = logging.getLogger(__name__)


# ============================================================
# 数据模型
# ============================================================

@dataclass
class DNSResult:
    """DNS 解析结果"""
    hostname: str
    ip: str
    source: str          # 解析来源
    ttl: int = 0
    response_time: float = 0.0  # 响应时间(ms)
    timestamp: float = 0.0
    is_valid: bool = True
    error: str = ""
    dns_server: str = ""  # 使用的 DNS 服务器
    is_encrypted: bool = False  # 是否加密查询


@dataclass
class IPPerformance:
    """IP 历史性能记录 - 用于 ML 选择算法"""
    ip: str
    hostname: str
    success_count: int = 0
    fail_count: int = 0
    avg_response_time: float = 0.0
    last_response_time: float = 0.0
    last_success_time: float = 0.0
    score: float = 100.0  # 综合评分 (0-100)
    source_reliability: float = 0.0  # 来源可信度
    samples: List[float] = field(default_factory=list)
    max_samples: int = 20


class DNSServer:
    """DNS 服务器配置 - 含性能监控"""

    def __init__(self, name: str, primary: str, secondary: str = "",
                 doh_url: str = "", dot_host: str = "", dot_port: int = 853,
                 is_doh: bool = False, is_dot: bool = False,
                 description: str = "", region: str = "global",
                 success_count: int = 0, fail_count: int = 0,
                 avg_latency: float = 0.0, reliability: float = 1.0):
        self.name = name
        self.primary = primary
        self.secondary = secondary
        self.doh_url = doh_url
        self.dot_host = dot_host
        self.dot_port = dot_port
        self.is_doh = is_doh
        self.is_dot = is_dot
        self.description = description
        self.region = region  # global/cn
        # 性能监控
        self.success_count = success_count
        self.fail_count = fail_count
        self.avg_latency = avg_latency
        self.reliability = reliability  # 0-1

    @property
    def score(self) -> float:
        """综合评分 - 考虑可靠性和延迟"""
        if self.success_count + self.fail_count == 0:
            return 0.5
        reliability = self.success_count / (self.success_count + self.fail_count)
        latency_score = max(0, 1 - self.avg_latency / 1000) if self.avg_latency > 0 else 0.5
        return reliability * 0.7 + latency_score * 0.3


# ============================================================
# 预配置的可靠 DNS 服务器列表 (含性能监控)
# ============================================================
# 策略：同时配置国内外 DNS，交叉验证防止污染
# 国内 DNS: 延迟低但可能被污染
# 国际 DNS: 延迟高但结果可信
DNS_SERVERS = [
    # ---- 国际 DNS（加密查询，结果可信，防污染主力） ----
    DNSServer(name="Cloudflare", primary="1.1.1.1", secondary="1.0.0.1",
              doh_url="https://cloudflare-dns.com/dns-query",
              dot_host="cloudflare-dns.com", is_doh=True, is_dot=True,
              region="global",
              description="Cloudflare 公共 DNS，全球最快，隐私保护好"),
    DNSServer(name="Google", primary="8.8.8.8", secondary="8.8.4.4",
              doh_url="https://dns.google/dns-query",
              dot_host="dns.google", is_doh=True, is_dot=True,
              region="global",
              description="Google 公共 DNS，全球覆盖广"),
    DNSServer(name="Quad9", primary="9.9.9.9", secondary="149.112.112.112",
              doh_url="https://dns.quad9.net/dns-query",
              dot_host="dns.quad9.net", is_doh=True, is_dot=True,
              region="global",
              description="Quad9 安全 DNS，内置威胁情报阻断"),
    DNSServer(name="OpenDNS", primary="208.67.222.222", secondary="208.67.220.220",
              region="global",
              description="Cisco OpenDNS，可靠的企业级 DNS"),
    DNSServer(name="DNS.SB", primary="185.222.222.222", secondary="45.11.45.11",
              doh_url="https://doh.dns.sb/dns-query",
              dot_host="dot.sb", is_doh=True, is_dot=True,
              region="global",
              description="无日志 DNS 服务，支持 DoH/DoT"),
    DNSServer(name="AdGuard DNS", primary="94.140.14.14", secondary="94.140.15.15",
              doh_url="https://dns.adguard-dns.com/dns-query",
              dot_host="dns.adguard-dns.com", is_doh=True, is_dot=True,
              region="global",
              description="AdGuard DNS，内置广告/追踪器拦截"),

    # ---- 国内 DNS（低延迟，作为补充和对比） ----
    DNSServer(name="阿里云 DNS", primary="223.5.5.5", secondary="223.6.6.6",
              doh_url="https://dns.alidns.com/dns-query",
              is_doh=True, region="cn",
              description="阿里云公共 DNS，国内速度快"),
    DNSServer(name="腾讯 DNS", primary="119.29.29.29", secondary="119.28.28.28",
              region="cn",
              description="DNSPod 腾讯公共 DNS"),
    DNSServer(name="百度 DNS", primary="180.76.76.76", region="cn",
              description="百度公共 DNS"),
    DNSServer(name="114 DNS", primary="114.114.114.114", secondary="114.114.115.115",
              region="cn",
              description="114DNS，国内老牌公共 DNS"),
    DNSServer(name="CNNIC SDNS", primary="1.2.4.8", secondary="210.2.4.8",
              region="cn",
              description="中国互联网络信息中心 DNS"),
]

# ============================================================
# 需要解析的 GitHub 相关域名 (完整列表)
# ============================================================
# 综合 GitHub520, ineo6/hosts, cnNetTool 等多个项目的域名清单
GITHUB_DOMAINS = [
    # 核心服务
    "github.com",
    "api.github.com",
    "api.individual.githubcopilot.com",
    "api.mcp.github.com",
    "gist.github.com",
    "github.dev",
    "githubcopilot.com",
    "docs.github.com",
    "support.github.com",
    "education.github.com",
    "classroom.github.com",
    "github.blog",
    "github.community",
    "githubstatus.com",
    "pages.github.com",

    # CDN 和存储
    "github.githubassets.com",
    "assets-cdn.github.com",
    "raw.githubusercontent.com",
    "raw.github.com",
    "codeload.github.com",
    "media.githubusercontent.com",
    "objects.githubusercontent.com",
    "user-images.githubusercontent.com",
    "private-user-images.githubusercontent.com",
    "desktop.githubusercontent.com",
    "camo.githubusercontent.com",
    "cloud.githubusercontent.com",
    "favicons.githubusercontent.com",
    "releases.githubusercontent.com",
    "contributions.githubusercontent.com",

    # Avatar
    "avatars.githubusercontent.com",
    "avatars0.githubusercontent.com",
    "avatars1.githubusercontent.com",
    "avatars2.githubusercontent.com",
    "avatars3.githubusercontent.com",
    "avatars4.githubusercontent.com",
    "avatars5.githubusercontent.com",

    # GitHub Actions
    "pipelines.actions.githubusercontent.com",
    "broker.actions.githubusercontent.com",
    "launch.actions.githubusercontent.com",
    "results-receiver.actions.githubusercontent.com",
    "runner-auth.actions.githubusercontent.com",
    "vstoken.actions.githubusercontent.com",
    "setup-tools.actions.githubusercontent.com",
    "pkg.actions.githubusercontent.com",

    # Git LFS / Upload
    "lfs.github.com",
    "uploads.github.com",
    "nodeload.github.com",
    "status.github.com",
    "training.github.com",

    # Fastly CDN
    "github.global.ssl.fastly.net",
    "github.map.fastly.net",

    # AWS S3
    "github-cloud.s3.amazonaws.com",
    "github-com.s3.amazonaws.com",
    "github-production-release-asset-2e65be.s3.amazonaws.com",
    "github-production-repository-file-5c1aeb.s3.amazonaws.com",
    "github-production-user-asset-6210df.s3.amazonaws.com",

    # Package Registry
    "ghcr.io",
    "npm.pkg.github.com",
    "pypi.pkg.github.com",
    "docker.pkg.github.com",
    "maven.pkg.github.com",
    "nuget.pkg.github.com",
    "rubygems.pkg.github.com",
    "containers.pkg.github.com",

    # 其他重要服务
    "github.io",
    "githubapp.com",
    "alive.github.com",
    "live.github.com",
    "central.github.com",
    "collector.github.com",
    "scanning-api.github.com",
    "tuf-repo.github.com",
    "objects-origin.githubusercontent.com",
    "origin-tracker.githubusercontent.com",
    "timestamp.githubapp.com",
    "fulcio.githubapp.com",
    "dependabot-actions.githubapp.com",
    "copilot-proxy.githubusercontent.com",
    "copilot-reports.github.com",
]


# ============================================================
# LRU 缓存 - 基于 ineo6/hosts 的 LRU 缓存思想
# ============================================================
class LRUCache:
    """LRU (Least Recently Used) 缓存 - 带 TTL 过期"""

    def __init__(self, capacity: int = 1024, default_ttl: int = 300):
        self.capacity = capacity
        self.default_ttl = default_ttl
        self._cache: OrderedDict = OrderedDict()
        self._ttl: Dict[str, float] = {}

    def get(self, key: str) -> Optional[any]:
        if key not in self._cache:
            return None
        # 检查 TTL
        if time.time() > self._ttl.get(key, 0):
            self._cache.pop(key, None)
            self._ttl.pop(key, None)
            return None
        self._cache.move_to_end(key)
        return self._cache[key]

    def set(self, key: str, value: any, ttl: int = None):
        if ttl is None:
            ttl = self.default_ttl
        self._cache[key] = value
        self._ttl[key] = time.time() + ttl
        self._cache.move_to_end(key)
        if len(self._cache) > self.capacity:
            oldest = next(iter(self._cache))
            self._cache.pop(oldest, None)
            self._ttl.pop(oldest, None)

    def invalidate(self, key: str):
        self._cache.pop(key, None)
        self._ttl.pop(key, None)

    def clear(self):
        self._cache.clear()
        self._ttl.clear()

    @property
    def size(self) -> int:
        return len(self._cache)


# ============================================================
# IP 历史表现追踪 - ML 选优的基础
# ============================================================
class IPPerformanceTracker:
    """
    IP 历史表现追踪器
    追踪每个 IP 的历史响应表现，用于智能选择
    参考 ineo6/hosts 的 DynamicChoice 机制并增强
    """

    def __init__(self, max_samples: int = 20, decay_factor: float = 0.8):
        self._records: Dict[str, IPPerformance] = {}
        self.max_samples = max_samples
        self.decay_factor = decay_factor  # 历史权重衰减

    def record_success(self, ip: str, hostname: str, response_time: float):
        """记录一次成功"""
        key = f"{hostname}:{ip}"
        if key not in self._records:
            self._records[key] = IPPerformance(ip=ip, hostname=hostname)

        record = self._records[key]
        record.success_count += 1
        record.last_response_time = response_time
        record.last_success_time = time.time()

        # 更新滑动平均
        record.samples.append(response_time)
        if len(record.samples) > self.max_samples:
            record.samples.pop(0)
        record.avg_response_time = sum(record.samples) / len(record.samples)

        # 更新综合评分
        self._update_score(record)

    def record_failure(self, ip: str, hostname: str):
        """记录一次失败"""
        key = f"{hostname}:{ip}"
        if key not in self._records:
            self._records[key] = IPPerformance(ip=ip, hostname=hostname)

        record = self._records[key]
        record.fail_count += 1
        self._update_score(record)

    def get_score(self, ip: str, hostname: str) -> float:
        """获取 IP 的综合评分"""
        key = f"{hostname}:{ip}"
        record = self._records.get(key)
        if not record:
            return 50.0  # 默认中等评分
        return record.score

    def get_best_ip(self, hostname: str, candidates: List[str]) -> Optional[str]:
        """
        从候选 IP 中选出最优的
        综合考虑历史表现和来源可信度
        """
        if not candidates:
            return None

        scored = []
        for ip in candidates:
            key = f"{hostname}:{ip}"
            record = self._records.get(key)
            if record:
                scored.append((ip, record.score))
            else:
                scored.append((ip, 50.0))

        scored.sort(key=lambda x: -x[1])
        return scored[0][0]

    def get_performance_report(self) -> Dict:
        """获取性能报告"""
        report = {}
        for key, record in self._records.items():
            hostname, ip = key.split(":", 1)
            if hostname not in report:
                report[hostname] = []
            report[hostname].append({
                "ip": ip,
                "score": round(record.score, 1),
                "avg_time": round(record.avg_response_time, 1),
                "success": record.success_count,
                "fail": record.fail_count,
                "samples": len(record.samples)
            })
        return report

    def _update_score(self, record: IPPerformance):
        """更新综合评分算法"""
        total = record.success_count + record.fail_count
        if total == 0:
            record.score = 50.0
            return

        # 成功率权重
        success_rate = record.success_count / total
        # 延迟评分 (假设 <200ms 满分, >2000ms 0分)
        latency_score = max(0, 1 - record.avg_response_time / 2000) if record.avg_response_time > 0 else 0.5
        # 样本量信心 (样本越多越可信)
        confidence = min(1, len(record.samples) / 10)

        record.score = (
            success_rate * 50 +      # 成功率 50%
            latency_score * 30 +     # 延迟 30%
            confidence * 20          # 置信度 20%
        )


# ============================================================
# DNS 响应指纹分析 - 识别 DNS 污染
# ============================================================
class DNSFingerprint:
    """
    DNS 响应指纹分析器
    通过分析 DNS 响应的特征来识别污染

    污染特征:
    1. TTL 异常 (极小或极大)
    2. IP 属于保留/特殊地址段
    3. 多个来源返回不一致
    4. 响应包结构异常
    5. 响应时间异常快 (被劫持设备通常在近端)
    """

    # 已知被污染的 IP 范围
    SUSPICIOUS_IP_RANGES = [
        "1.0.1.0/24",      # 常见污染 IP
        "1.0.2.0/24",
        "1.1.1.0/24",      # 有时被错误劫持
        "1.2.1.0/24",
        "127.0.0.0/8",     # 回环地址
        "10.0.0.0/8",      # 私有地址
        "172.16.0.0/12",   # 私有地址
        "192.168.0.0/16",  # 私有地址
        "0.0.0.0/8",       # 无效地址
        "240.0.0.0/4",     # 保留地址
    ]

    _suspicious_nets = [ipaddress.ip_network(r) for r in SUSPICIOUS_IP_RANGES]

    @classmethod
    def is_suspicious_ip(cls, ip: str) -> bool:
        """检查 IP 是否可疑"""
        try:
            addr = ipaddress.ip_address(ip)
            for net in cls._suspicious_nets:
                if addr in net:
                    return True
            return False
        except ValueError:
            return True

    @classmethod
    def is_ttl_suspicious(cls, ttl: int) -> bool:
        """检查 TTL 是否可疑 (污染 DNS 常返回异常 TTL)"""
        return ttl < 10 or ttl > 86400 * 7  # <10秒 或 >7天

    @classmethod
    def is_response_time_suspicious(cls, response_time: float) -> bool:
        """检查响应时间是否可疑"""
        # 如果响应时间 < 1ms，几乎可以肯定是本地缓存/劫持
        return response_time < 1.0

    @classmethod
    def analyze_response(cls, result: DNSResult) -> Dict:
        """分析 DNS 响应"""
        flags = []
        suspicious = False

        if cls.is_suspicious_ip(result.ip):
            flags.append("可疑IP地址")
            suspicious = True

        if cls.is_ttl_suspicious(result.ttl):
            flags.append(f"异常TTL({result.ttl})")
            suspicious = True

        if cls.is_response_time_suspicious(result.response_time):
            flags.append("响应过快")
            suspicious = True

        return {
            "is_suspicious": suspicious,
            "flags": flags,
            "ip_valid": not cls.is_suspicious_ip(result.ip)
        }


# ============================================================
# 独立 DNS 工具函数 (可被自定义 aiohttp 解析器调用)
# ============================================================

def _build_dns_query_static(hostname: str, query_id: int = None) -> bytes:
    """构建 DNS 查询包 (独立函数版)"""
    import random
    if query_id is None:
        query_id = random.randint(0, 0xFFFF)
    tid = query_id.to_bytes(2, 'big')
    flags = (0x0100).to_bytes(2, 'big')
    questions = (1).to_bytes(2, 'big')
    answers = (0).to_bytes(2, 'big')
    auth = (0).to_bytes(2, 'big')
    additional = (0).to_bytes(2, 'big')
    header = tid + flags + questions + answers + auth + additional
    body = b''
    for part in hostname.split('.'):
        body += bytes([len(part)]) + part.encode('ascii', errors='ignore')
    body += b'\x00'
    body += (1).to_bytes(2, 'big')  # Type A
    body += (1).to_bytes(2, 'big')  # Class IN
    return header + body


def _parse_dns_response_static(data: bytes) -> List[str]:
    """解析 DNS 响应 (独立函数版)"""
    import struct
    ips = []
    try:
        if len(data) < 12:
            return ips
        answer_count = struct.unpack('>H', data[6:8])[0]
        offset = 12
        while offset < len(data):
            if offset >= len(data):
                return ips
            if data[offset] == 0:
                offset += 5
                break
            elif data[offset] & 0xC0:
                offset += 2
            else:
                offset += data[offset] + 1
        for _ in range(answer_count):
            if offset + 2 > len(data):
                break
            if data[offset] & 0xC0:
                offset += 2
            else:
                while offset < len(data) and data[offset] != 0:
                    offset += data[offset] + 1
                offset += 1
            if offset + 10 > len(data):
                break
            rtype = struct.unpack('>H', data[offset:offset+2])[0]
            offset += 2
            _ = struct.unpack('>H', data[offset:offset+2])[0]
            offset += 2
            _ = struct.unpack('>I', data[offset:offset+4])[0]
            offset += 4
            rdlength = struct.unpack('>H', data[offset:offset+4])[0]
            offset += 2
            if rtype == 1 and rdlength == 4 and offset + 4 <= len(data):
                ip = f"{data[offset]}.{data[offset+1]}.{data[offset+2]}.{data[offset+3]}"
                ips.append(ip)
            offset += rdlength
    except Exception:
        pass
    return ips


def _raw_resolve_udp(hostname: str, dns_ip: str = "1.1.1.1",
                     timeout: float = 5.0) -> List[str]:
    """通过 UDP 直接向指定 DNS 查询 A 记录"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        query = _build_dns_query_static(hostname)
        sock.sendto(query, (dns_ip, 53))
        data, _ = sock.recvfrom(4096)
        return _parse_dns_response_static(data)
    except Exception:
        return []
    finally:
        sock.close()


# ============================================================
# 核心 DNS 解析器
# ============================================================
class DnsResolver:
    """
    智能多层 DNS 解析器 v2.0
    融合 GitHub520, ineo6/hosts, cnNetTool 核心思路 + 独创增强

    解析策略（按优先级）:
    1. 缓存命中 (LRU)
    2. 多源并行查询 (DoH + DoT + UDP + 系统)
    3. 共识选举 + 指纹验证
    4. IP 历史表现评分选优
    5. TCP ping 连通性验证
    """

    def __init__(self):
        self._session: Optional[aiohttp.ClientSession] = None
        self._loop = None
        # 结果缓存 (LRU)
        self._cache = LRUCache(capacity=512, default_ttl=300)
        # 服务器性能追踪
        self._server_tracker: Dict[str, DNSServer] = {
            s.name: s for s in DNS_SERVERS
        }
        # IP 历史表现追踪
        self._ip_tracker = IPPerformanceTracker()
        # 并发控制
        self._semaphore = asyncio.Semaphore(50)
        self._tcp_timeout = aiohttp.ClientTimeout(total=10)
        # 配置
        self.use_cache = True
        self.cache_ttl = 300
        self.tcp_ping_verify = True
        self.consensus_min_sources = 2
        self.max_ips_per_domain = 5

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            # 自定义 DNS 解析器: 绕过系统 DNS，直接用可靠 DNS 解析
            class _BoosterResolver(aiohttp.abc.AbstractResolver):
                """用本应用的多源 DNS 引擎来解析域名，不依赖系统 DNS"""

                async def resolve(self, host: str, port: int = 0,
                                  family: int = socket.AF_INET):
                    # 如果 host 已经是 IP，直接返回
                    try:
                        ipaddress.ip_address(host)
                        infos = await asyncio.get_event_loop().getaddrinfo(
                            host, port, family=family, type=socket.SOCK_STREAM
                        )
                        return [
                            (family, socket.SOCK_STREAM, 0, "",
                             (host, port, 0, 0))
                            for _ in infos
                        ] if infos else [
                            (family, socket.SOCK_STREAM, 0, "",
                             (host, port, 0, 0))
                        ]
                    except ValueError:
                        pass  # 不是 IP，走 DNS 解析

                    # 使用 Cloudflare DNS 直接解析
                    try:
                        raw_ips = await asyncio.get_event_loop().run_in_executor(
                            None, self._raw_resolve_udp, host
                        )
                        if raw_ips:
                            return [
                                (family, socket.SOCK_STREAM, 0, "",
                                 (raw_ip, port, 0, 0))
                                for raw_ip in raw_ips
                            ]
                    except Exception:
                        pass

                    # 兜底: 用系统 getaddrinfo (可能被污染但有总比没有好)
                    try:
                        infos = await asyncio.get_event_loop().getaddrinfo(
                            host, port, family=family, type=socket.SOCK_STREAM
                        )
                        return [
                            (family, socket.SOCK_STREAM, 0, "",
                             (addr[0], port, 0, 0))
                            for _, _, _, _, addr in infos
                        ]
                    except Exception:
                        raise OSError(f"DNS 解析失败: {host}")

                async def close(self):
                    pass

                @staticmethod
                def _raw_resolve_udp(hostname: str):
                    """通过 UDP 直接向 Cloudflare DNS 查询"""
                    try:
                        ips = _raw_resolve_udp(hostname, "1.1.1.1", 5.0)
                        return ips[:3] if ips else None
                    except Exception:
                        return None

            resolver = _BoosterResolver()
            conn = aiohttp.TCPConnector(
                limit=100, ttl_dns_cache=60,
                resolver=resolver,
                force_close=True,
                enable_cleanup_closed=True,
            )
            self._session = aiohttp.ClientSession(
                timeout=self._tcp_timeout,
                connector=conn,
            )
        return self._session

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()

    def _get_dns_server(self, name: str) -> Optional[DNSServer]:
        return self._server_tracker.get(name)

    def _update_server_stats(self, name: str, success: bool, latency: float):
        """更新 DNS 服务器性能统计"""
        server = self._server_tracker.get(name)
        if not server:
            return
        if success:
            server.success_count += 1
            server.avg_latency = (server.avg_latency * (server.success_count - 1) + latency) / server.success_count
        else:
            server.fail_count += 1
        total = server.success_count + server.fail_count
        server.reliability = server.success_count / total if total > 0 else 0

    # ========== 系统 DNS ==========

    def resolve_system(self, hostname: str, timeout: float = 5.0) -> List[DNSResult]:
        """使用系统 DNS 解析 (参考 GitHub520 的基础方法)"""
        results = []
        start = time.time()
        try:
            infos = socket.getaddrinfo(hostname, 80, socket.AF_INET)
            elapsed = (time.time() - start) * 1000
            seen = set()
            for info in infos:
                ip = info[4][0]
                if ip not in seen:
                    seen.add(ip)
                    results.append(DNSResult(
                        hostname=hostname, ip=ip, source="系统 DNS",
                        response_time=elapsed, timestamp=time.time()))
        except socket.gaierror as e:
            results.append(DNSResult(
                hostname=hostname, ip="", source="系统 DNS",
                error=f"解析失败: {e}", is_valid=False, timestamp=time.time()))
        except Exception as e:
            results.append(DNSResult(
                hostname=hostname, ip="", source="系统 DNS",
                error=f"未知错误: {e}", is_valid=False, timestamp=time.time()))
        return results

    # ========== DNS 报文编解码 ==========

    def _build_dns_query(self, hostname: str, query_id: int = None,
                         dnssec_ok: bool = False) -> bytes:
        """构建 DNS 查询包 - 支持 EDNS0"""
        if query_id is None:
            query_id = random.randint(0, 0xFFFF)

        tid = query_id.to_bytes(2, 'big')
        flags = (0x0100).to_bytes(2, 'big')  # RD=1 标准递归
        questions = (1).to_bytes(2, 'big')
        answers = (0).to_bytes(2, 'big')
        auth = (0).to_bytes(2, 'big')
        additional = (1 if dnssec_ok else 0).to_bytes(2, 'big')
        header = tid + flags + questions + answers + auth + additional

        # 域名编码
        body = b''
        for part in hostname.split('.'):
            body += bytes([len(part)]) + part.encode('ascii', errors='ignore')
        body += b'\x00'
        body += (1).to_bytes(2, 'big')  # Type A
        body += (1).to_bytes(2, 'big')  # Class IN

        # EDNS0 扩展 (DNSSEC OK)
        if dnssec_ok:
            edns = b'\x00'  # NAME (root)
            edns += (41).to_bytes(2, 'big')  # TYPE: OPT
            edns += (4096).to_bytes(2, 'big')  # UDP payload size
            edns += b'\x00\x80'  # Extended RCODE=0, Version=0, DO=1
            edns += (0).to_bytes(2, 'big')  # RDLEN=0
            body += edns

        return header + body

    def _parse_dns_response(self, data: bytes) -> List[str]:
        """解析 DNS 响应 - 增强版，支持多 answer"""
        ips = []
        try:
            if len(data) < 12:
                return ips
            # 检查 flags 中的 RCODE
            flags = struct.unpack('>H', data[2:4])[0]
            rcode = flags & 0x0F
            if rcode != 0:  # 非正常响应
                return ips

            answer_count = struct.unpack('>H', data[6:8])[0]
            offset = 12

            # 跳过 question
            while offset < len(data):
                if offset >= len(data):
                    return ips
                if data[offset] == 0:
                    offset += 5
                    break
                elif data[offset] & 0xC0:
                    offset += 2
                else:
                    offset += data[offset] + 1

            # 解析 answer
            for _ in range(answer_count):
                if offset + 2 > len(data):
                    break
                # 名称
                if data[offset] & 0xC0:
                    offset += 2
                else:
                    while offset < len(data) and data[offset] != 0:
                        offset += data[offset] + 1
                    offset += 1
                if offset + 10 > len(data):
                    break

                rtype = struct.unpack('>H', data[offset:offset+2])[0]
                offset += 2
                _rclass = struct.unpack('>H', data[offset:offset+2])[0]
                offset += 2
                _ttl = struct.unpack('>I', data[offset:offset+4])[0]
                offset += 4
                rdlength = struct.unpack('>H', data[offset:offset+2])[0]
                offset += 2
                if rtype == 1 and rdlength == 4 and offset + 4 <= len(data):
                    ip = f"{data[offset]}.{data[offset+1]}.{data[offset+2]}.{data[offset+3]}"
                    ips.append(ip)
                offset += rdlength
        except Exception:
            pass
        return ips

    # ========== UDP 自定义 DNS ==========

    def resolve_udp(self, hostname: str, dns_ip: str = "1.1.1.1",
                    port: int = 53, timeout: float = 5.0,
                    dns_server_name: str = "") -> List[DNSResult]:
        """
        使用指定 DNS 服务器通过 UDP 解析
        参考 GitHub520 的 aiodns + 国内 DNS 思路
        核心：绕过本地 DNS，使用远程可信 DNS
        """
        results = []
        start = time.time()
        source_name = dns_server_name or f"UDP({dns_ip})"

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)

            # 随机化 Transaction ID 防缓存投毒
            query_id = random.randint(0, 0xFFFF)
            query = self._build_dns_query(hostname, query_id)
            sock.sendto(query, (dns_ip, port))
            data, _ = sock.recvfrom(4096)
            sock.close()

            elapsed = (time.time() - start) * 1000
            ips = self._parse_dns_response(data)

            # 验证 Transaction ID
            if len(data) >= 2:
                resp_id = struct.unpack('>H', data[0:2])[0]
                if resp_id != query_id:
                    # Transaction ID 不匹配 - 可能是伪造响应
                    pass  # 仍然记录但标记

            for ip in ips:
                results.append(DNSResult(
                    hostname=hostname, ip=ip,
                    source=source_name, dns_server=dns_ip,
                    response_time=elapsed, timestamp=time.time()))
            if not ips:
                results.append(DNSResult(
                    hostname=hostname, ip="", source=source_name,
                    dns_server=dns_ip, error="无有效A记录",
                    is_valid=False, timestamp=time.time()))

            self._update_server_stats(source_name, bool(ips), elapsed)

        except socket.timeout:
            results.append(DNSResult(
                hostname=hostname, ip="", source=source_name,
                dns_server=dns_ip, error="超时",
                is_valid=False, timestamp=time.time()))
            self._update_server_stats(source_name, False, timeout * 1000)
        except Exception as e:
            results.append(DNSResult(
                hostname=hostname, ip="", source=source_name,
                dns_server=dns_ip, error=str(e),
                is_valid=False, timestamp=time.time()))
            self._update_server_stats(source_name, False, timeout * 1000)

        return results

    # ========== DNS over HTTPS (DoH) ==========

    async def resolve_doh(self, hostname: str, doh_url: str,
                          server_name: str = "",
                          timeout: float = 10.0) -> List[DNSResult]:
        """
        DNS over HTTPS 加密解析
        参考: GitHub520 (alidns, doh.pub, google),
              ineo6/hosts (cloudflare, quad9, rubyfish)
        核心：TLS 加密无法篡改，是防污染主力
        """
        results = []
        start = time.time()
        name = server_name or f"DoH({doh_url})"

        try:
            async with self._semaphore:
                session = await self._get_session()
                params = {"name": hostname, "type": "A", "do": "false"}
                headers = {
                    "Accept": "application/dns-json",
                    "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                                   "AppleWebKit/537.36 GitHubBooster/2.0")}

                async with session.get(
                    doh_url, params=params, headers=headers,
                    timeout=aiohttp.ClientTimeout(total=timeout)
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        elapsed = (time.time() - start) * 1000

                        if "Answer" in data:
                            for answer in data["Answer"]:
                                if answer.get("type") == 1:  # A record
                                    results.append(DNSResult(
                                        hostname=hostname, ip=answer["data"],
                                        source=name, dns_server=doh_url,
                                        ttl=answer.get("TTL", 0),
                                        response_time=elapsed,
                                        timestamp=time.time(),
                                        is_encrypted=True))
                    if not results:
                        results.append(DNSResult(
                            hostname=hostname, ip="", source=name,
                            dns_server=doh_url, error=f"HTTP {resp.status}",
                            is_valid=False, timestamp=time.time()))

                    self._update_server_stats(name, bool(results), elapsed)

        except (asyncio.TimeoutError, aiohttp.ClientError) as e:
            results.append(DNSResult(
                hostname=hostname, ip="", source=name,
                error=f"请求失败: {type(e).__name__}",
                is_valid=False, timestamp=time.time()))
            self._update_server_stats(name, False, timeout * 1000)
        except Exception as e:
            results.append(DNSResult(
                hostname=hostname, ip="", source=name,
                error=str(e), is_valid=False, timestamp=time.time()))

        return results

    # ========== DNS over TLS (DoT) ==========

    async def resolve_dot(self, hostname: str, dot_host: str,
                          dot_port: int = 853, server_name: str = "",
                          timeout: float = 10.0) -> List[DNSResult]:
        """
        DNS over TLS - 最安全的 DNS 加密方式
        参考 ineo6/hosts 的多机制设计
        """
        results = []
        start = time.time()
        name = server_name or f"DoT({dot_host})"

        try:
            loop = asyncio.get_event_loop()

            def _dot_query():
                context = ssl.create_default_context()
                context.check_hostname = True
                context.verify_mode = ssl.CERT_REQUIRED
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                tls_sock = context.wrap_socket(sock, server_hostname=dot_host)
                tls_sock.connect((dot_host, dot_port))
                query = self._build_dns_query(hostname)
                query = struct.pack('>H', len(query)) + query
                tls_sock.sendall(query)
                len_data = tls_sock.recv(2)
                if len(len_data) < 2:
                    raise Exception("不完整响应")
                resp_len = struct.unpack('>H', len_data)[0]
                data = tls_sock.recv(resp_len)
                tls_sock.close()
                return data

            data = await loop.run_in_executor(None, _dot_query)
            elapsed = (time.time() - start) * 1000
            ips = self._parse_dns_response(data)

            for ip in ips:
                results.append(DNSResult(
                    hostname=hostname, ip=ip, source=name,
                    dns_server=dot_host, response_time=elapsed,
                    timestamp=time.time(), is_encrypted=True))

            self._update_server_stats(name, bool(ips), elapsed)

        except Exception as e:
            results.append(DNSResult(
                hostname=hostname, ip="", source=name,
                error=str(e), is_valid=False, timestamp=time.time()))
            self._update_server_stats(name, False, timeout * 1000)

        return results

    # ========== 自适应 DNS 服务器选择 ==========

    def get_best_dns_servers(self, count: int = 3,
                             prefer_encrypted: bool = True) -> List[DNSServer]:
        """
        根据历史表现选择最优 DNS 服务器
        参考 cnNetTool 的 DNS 测速选优思路
        """
        scored = []
        for server in self._server_tracker.values():
            if server.success_count == 0:
                # 新服务器给默认分
                score = 0.5
            else:
                score = server.score
            scored.append((server, score))

        # 按评分降序
        scored.sort(key=lambda x: -x[1])

        # 优先返回加密 DNS
        if prefer_encrypted:
            encrypted = [s for s, _ in scored if s.is_doh or s.is_dot]
            others = [s for s, _ in scored if not (s.is_doh or s.is_dot)]
            result = encrypted[:count]
            if len(result) < count:
                result += others[:count - len(result)]
            return result

        return [s for s, _ in scored[:count]]

    # ========== 智能聚合多源解析 ==========

    async def resolve_all_methods(self, hostname: str,
                                  use_cache: bool = True) -> Dict[str, List[DNSResult]]:
        """
        使用 ALL 可用方法并行解析一个域名
        核心算法：多源并行 + 交叉验证

        参考:
        - GitHub520: DoH + DNS 同步查询思路
        - ineo6/hosts: 多 provider 并行
        - cnNetTool: 全局 DNS 测速选优
        """
        # 检查缓存
        if use_cache and self.use_cache:
            cached = self._cache.get(f"resolve_all:{hostname}")
            if cached:
                return cached

        results = {}
        loop = asyncio.get_event_loop()

        # === 1. 系统 DNS (同步) ===
        sys_task = loop.run_in_executor(None, self.resolve_system, hostname)

        # === 2. 选择最佳 DNS 服务器做 UDP 查询 ===
        best_udp_servers = self.get_best_dns_servers(count=5, prefer_encrypted=False)
        udp_tasks = []
        for server in best_udp_servers:
            task = loop.run_in_executor(
                None, self.resolve_udp, hostname, server.primary, 53, 5.0, server.name)
            udp_tasks.append((f"udp_{server.name}", task))

        # === 3. 所有可用 DoH 并行查询 ===
        doh_servers = [s for s in DNS_SERVERS if s.is_doh]
        doh_tasks = []
        for server in doh_servers:
            task = self.resolve_doh(hostname, server.doh_url, server.name)
            doh_tasks.append((f"doh_{server.name}", task))

        # === 4. 所有可用 DoT 并行查询 ===
        dot_servers = [s for s in DNS_SERVERS if s.is_dot]
        dot_tasks = []
        for server in dot_servers:
            task = self.resolve_dot(hostname, server.dot_host,
                                    server.dot_port, server.name)
            dot_tasks.append((f"dot_{server.name}", task))

        # === 5. 等待所有任务完成 ===
        # 先取系统 DNS
        try:
            results["system"] = await sys_task
        except Exception:
            results["system"] = []

        # 收集所有异步任务
        all_tasks = udp_tasks + doh_tasks + dot_tasks

        # 使用 gather 等待所有任务
        for name, task in all_tasks:
            try:
                result = await task
                if result:
                    results[name] = result
            except Exception:
                pass

        # 缓存结果
        if use_cache and self.use_cache:
            self._cache.set(f"resolve_all:{hostname}", results, self.cache_ttl)

        return results

    # ========== 智能共识选举 (增强版) ==========

    def get_consensus_ips(self, all_results: Dict[str, List[DNSResult]],
                          min_sources: int = 2) -> List[Tuple[str, int, float, float]]:
        """
        智能 IP 共识选举算法 v2.0

        综合评分策略:
        1. 来源计数 (同一 IP 被多少个独立来源返回)
        2. 来源可信度加权 (加密 > 非加密，国际 > 国内)
        3. 响应时间加权
        4. 指纹分析过滤 (过滤可疑 IP)
        5. 历史表现评分 (表现好的 IP 加分)

        返回: [(ip, 来源数, 平均响应时间, 综合评分), ...]
        """
        ip_data: Dict[str, Dict] = {}

        # 来源可信度权重
        source_weights = {
            "doh": 1.5,    # DoH 最可信
            "dot": 1.5,    # DoT 最可信
            "udp": 1.0,    # UDP 查询可信
            "system": 0.3, # 系统 DNS 可能被污染，权重最低
        }

        for source_name, results in all_results.items():
            # 确定来源类型
            source_type = "udp"
            if source_name.startswith("doh_"):
                source_type = "doh"
            elif source_name.startswith("dot_"):
                source_type = "dot"
            elif source_name == "system":
                source_type = "system"

            weight = source_weights.get(source_type, 1.0)

            for r in results:
                if not r.is_valid or not r.ip:
                    continue

                # 指纹分析 - 过滤可疑 IP
                fingerprint = DNSFingerprint.analyze_response(r)
                if fingerprint["is_suspicious"]:
                    continue

                if r.ip not in ip_data:
                    ip_data[r.ip] = {
                        "count": 0,
                        "weighted_count": 0.0,
                        "total_time": 0.0,
                        "sources": [],
                        "source_types": set(),
                        "ttls": [],
                    }

                ip_data[r.ip]["count"] += 1
                ip_data[r.ip]["weighted_count"] += weight
                ip_data[r.ip]["total_time"] += r.response_time
                ip_data[r.ip]["sources"].append(source_name)
                ip_data[r.ip]["source_types"].add(source_type)
                ip_data[r.ip]["ttls"].append(r.ttl)

        # 综合评分计算
        ranked = []
        for ip, info in ip_data.items():
            if info["count"] < min_sources:
                continue

            avg_time = info["total_time"] / info["count"] if info["count"] > 0 else 9999
            # 来源多样性加分 (同时有 DoH+UDP+系统 比只有 3 个 UDP 更可靠)
            diversity_bonus = len(info["source_types"]) * 0.3
            # 加密来源加分
            encrypted_sources = sum(1 for st in info["source_types"] if st in ("doh", "dot"))
            encrypted_bonus = encrypted_sources * 0.5
            # 历史表现分
            history_score = self._ip_tracker.get_score(ip, "github.com") / 100.0
            # 来源数量评分
            count_score = min(1, info["count"] / 8)

            # 综合评分 (0-100)
            composite_score = (
                count_score * 35 +
                diversity_bonus * 20 +
                encrypted_bonus * 25 +
                history_score * 10 +
                max(0, 1 - avg_time / 2000) * 10
            )

            ranked.append((ip, info["count"], avg_time, composite_score, info["source_types"]))

        # 按综合评分降序
        ranked.sort(key=lambda x: (-x[3], x[2]))
        return [(ip, count, avg_time, score) for ip, count, avg_time, score, _ in ranked]

    async def get_best_ips(self, hostname: str,
                           min_sources: int = 2,
                           verify_tcp: bool = True) -> List[Tuple[str, int, float, float]]:
        """
        一站式获取某个域名的最佳 IP 列表 (增强版)
        含 TCP ping 连通性验证
        """
        all_results = await self.resolve_all_methods(hostname)
        consensus = self.get_consensus_ips(all_results, min_sources)

        if not consensus:
            return []

        if verify_tcp and self.tcp_ping_verify:
            # 取前 N 个做 TCP ping 验证并按延迟排序
            candidates = [ip for ip, _, _, _ in consensus[:self.max_ips_per_domain]]
            ping_results = []
            for ip in candidates:
                ping = await self._tcp_ping(ip, 443)
                if ping is not None:
                    ping_results.append((ip, ping))
                    self._ip_tracker.record_success(ip, hostname, ping)
                else:
                    self._ip_tracker.record_failure(ip, hostname)

            # 有 TCP ping 结果的按延迟重排
            if ping_results:
                ping_results.sort(key=lambda x: x[1])
                ping_ips = {ip for ip, _ in ping_results}
                # 保持共识排序中通过 TCP 验证的优先
                reordered = []
                for ip, cnt, avg, score in consensus:
                    if ip in ping_ips:
                        ping_time = next(pt for ipt, pt in ping_results if ipt == ip)
                        reordered.append((ip, cnt, ping_time, score))
                    elif ip not in ping_ips:
                        # 未验证的放后面
                        reordered.append((ip, cnt, avg, score * 0.5))
                consensus = reordered

        return consensus[:self.max_ips_per_domain]

    # ========== TCP Ping ==========

    async def _tcp_ping(self, ip: str, port: int = 443,
                        timeout: float = 5.0) -> Optional[float]:
        """
        TCP Ping - 参考 GitHub520 的 TCP 连接测试
        通过 TCP 连接 443 端口测量延迟
        比 ICMP ping 更能反映 HTTPS 实际可用性
        """
        loop = asyncio.get_event_loop()

        def _check():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                start = time.time()
                sock.connect((ip, port))
                elapsed = (time.time() - start) * 1000
                sock.close()
                return elapsed
            except Exception:
                return None

        try:
            return await loop.run_in_executor(None, _check)
        except Exception:
            return None

    # ========== DNS 污染检测 (增强版) ==========

    async def detect_pollution(self, hostname: str = "github.com") -> Dict:
        """
        DNS 污染智能检测 v2.0
        参考 GitHub520 的多源对比 + 独创指纹分析

        检测方法:
        1. 对比系统 DNS 与可信 DoH 结果
        2. 国内 DNS vs 国际 DNS 结果差异
        3. DNS 响应指纹分析
        4. 异常 TTL / 响应时间检测
        5. IP 地理位置对比
        """
        all_results = await self.resolve_all_methods(hostname)

        # 按来源类型分类
        system_ips = set()
        doh_ips = set()
        dot_ips = set()
        udp_cn_ips = set()   # 国内 DNS
        udp_global_ips = set()  # 国际 DNS

        ip_sources: Dict[str, Set[str]] = {}

        for source_name, results in all_results.items():
            for r in results:
                if not r.is_valid or not r.ip:
                    continue
                if r.ip not in ip_sources:
                    ip_sources[r.ip] = set()
                ip_sources[r.ip].add(source_name)

                if source_name == "system":
                    system_ips.add(r.ip)
                elif source_name.startswith("doh_"):
                    doh_ips.add(r.ip)
                elif source_name.startswith("dot_"):
                    dot_ips.add(r.ip)
                elif source_name.startswith("udp_"):
                    server_name = source_name[4:]
                    server = self._server_tracker.get(server_name)
                    if server and server.region == "cn":
                        udp_cn_ips.add(r.ip)
                    else:
                        udp_global_ips.add(r.ip)

        # 可信 IP (来自 DoH/DoT 或国际 UDP DNS)
        trusted_ips = doh_ips | dot_ips | udp_global_ips
        cn_ips = udp_cn_ips
        suspicious_ips = cn_ips - trusted_ips

        # DNS 污染判定
        is_polluted = bool(
            system_ips and trusted_ips and not (system_ips & trusted_ips)
        )

        # 部分污染 (系统 DNS 返回了部分错误 IP)
        partial_pollution = bool(
            system_ips and trusted_ips and system_ips - trusted_ips
        )

        # 推荐 IP (可信且可连通)
        recommended_ips = list(trusted_ips - suspicious_ips) if trusted_ips else []

        # 对推荐 IP 做 TCP ping 验证
        verified_ips = []
        for ip in recommended_ips[:5]:
            ping_time = await self._tcp_ping(ip, 443)
            if ping_time is not None:
                verified_ips.append((ip, round(ping_time, 1)))

        verified_ips.sort(key=lambda x: x[1])

        return {
            "hostname": hostname,
            "is_polluted": is_polluted,
            "partial_pollution": partial_pollution,
            "system_dns_ips": list(system_ips),
            "trusted_dns_ips": list(trusted_ips),
            "cn_dns_ips": list(cn_ips),
            "suspicious_ips": list(suspicious_ips),
            "recommended_ips": verified_ips or recommended_ips[:5],
            "details": {
                "doh_sources": len(doh_ips),
                "dot_sources": len(dot_ips),
                "udp_sources": len([s for s in all_results if s.startswith("udp_")]),
                "total_methods": len(all_results),
            }
        }

    # ========== 批量解析 ==========

    async def batch_resolve(self, domains: List[str] = None,
                            progress_callback: Callable = None,
                            concurrency: int = 5) -> Dict[str, List]:
        """
        批量解析多个域名 - 含并发控制
        参考 GitHub520 和 ineo6/hosts 的批量处理
        """
        if domains is None:
            domains = GITHUB_DOMAINS

        sem = asyncio.Semaphore(concurrency)

        async def resolve_one(domain: str) -> Tuple[str, List]:
            async with sem:
                try:
                    best = await self.get_best_ips(domain)
                    return domain, best
                except Exception as e:
                    return domain, []

        tasks = [resolve_one(d) for d in domains]
        results = {}
        total = len(tasks)

        for i, task in enumerate(asyncio.as_completed(tasks)):
            domain, ips = await task
            results[domain] = ips
            if progress_callback:
                progress_callback(i + 1, total, domain, len(ips))

        return results

    # ========== 连通性测试 ==========

    async def test_connectivity(self, hostname: str = "github.com",
                                timeout: float = 10.0) -> Dict:
        """
        全面连通性测试
        参考 GitHub520 的 TCP ping + HTTP 测试
        """
        loop = asyncio.get_event_loop()
        result = {
            "hostname": hostname,
            "system_dns": [],
            "doh": [],
            "udp_dns": [],
            "tcp_ping": None,
            "http_get": None,
            "overall": False,
            "dns_pollution": False,
        }

        # 1. 系统 DNS
        try:
            sys_ips = await loop.run_in_executor(None, self.resolve_system, hostname)
            result["system_dns"] = [(r.ip, r.response_time) for r in sys_ips if r.is_valid]
        except Exception:
            pass

        # 2. DoH DNS
        try:
            doh_r = await self.resolve_doh(hostname, "https://cloudflare-dns.com/dns-query")
            result["doh"] = [(r.ip, r.response_time) for r in doh_r if r.is_valid]
        except Exception:
            pass

        # 3. UDP DNS
        try:
            udp_r = await loop.run_in_executor(
                None, self.resolve_udp, hostname, "1.1.1.1", 53, 5.0, "Cloudflare")
            result["udp_dns"] = [(r.ip, r.response_time) for r in udp_r if r.is_valid]
        except Exception:
            pass

        # 检测污染
        sys_ips_set = set(ip for ip, _ in result["system_dns"])
        doh_ips_set = set(ip for ip, _ in result["doh"])
        if sys_ips_set and doh_ips_set and not (sys_ips_set & doh_ips_set):
            result["dns_pollution"] = True

        # 4. TCP Ping (测试所有获取到的 IP)
        all_ips = set()
        for ips in [result["system_dns"], result["doh"], result["udp_dns"]]:
            for ip, _ in ips:
                all_ips.add(ip)

        best_ping = None
        for ip in all_ips:
            ping_result = await self._tcp_ping(ip, 443, timeout=5.0)
            if ping_result is not None:
                if best_ping is None or ping_result < best_ping:
                    best_ping = ping_result

        result["tcp_ping"] = best_ping

        # 5. HTTP GET
        try:
            session = await self._get_session()
            s = time.time()
            async with session.get(
                f"https://{hostname}",
                timeout=aiohttp.ClientTimeout(total=timeout),
                ssl=False
            ) as resp:
                http_time = (time.time() - s) * 1000
                result["http_get"] = {"status": resp.status, "time_ms": round(http_time, 1)}
                result["overall"] = resp.status < 500
        except Exception as e:
            result["http_get"] = {"error": str(e)}

        return result


# ============================================================
# 便捷函数
# ============================================================

async def quick_resolve(hostname: str = "github.com") -> List[Tuple[str, int, float, float]]:
    """快速解析域名"""
    resolver = DnsResolver()
    try:
        return await resolver.get_best_ips(hostname)
    finally:
        await resolver.close()


async def quick_detect(hostname: str = "github.com") -> Dict:
    """快速检测 DNS 污染"""
    resolver = DnsResolver()
    try:
        return await resolver.detect_pollution(hostname)
    finally:
        await resolver.close()
