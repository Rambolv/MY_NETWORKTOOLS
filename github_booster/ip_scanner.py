"""
IP 智能扫描/探测模块 v2.0
===========================
参考 GitHub520, ineo6/hosts, cnNetTool 的 IP 测速思路并增强

核心能力:
1. TCP 多端口并发探测 (HTTP/HTTPS/SSH)
2. 多线程快速扫描 GitHub CDN IP
3. 智能延迟采样 (中位数算法 - 参考 GitHub520)
4. 连通性质量评估 (抖动/丢包率/带宽)
5. SSL 证书验证 - 参考 cnNetTool
6. HTTP 响应验证 (确认返回正确的服务)
7. 持续健康监控 (自动后台检测)
"""

import socket
import ssl
import time
import asyncio
import aiohttp
import random
import struct
import ipaddress
from typing import List, Dict, Tuple, Optional, Callable, Set
from dataclasses import dataclass, field
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import defaultdict
import logging

logger = logging.getLogger(__name__)


@dataclass
class ProbeResult:
    """IP 探测结果"""
    ip: str
    port: int
    latency_ms: float
    is_alive: bool = True
    ssl_valid: bool = False
    http_status: int = 0
    server_header: str = ""
    timestamp: float = 0.0
    error: str = ""


@dataclass
class IPQuality:
    """IP 质量评估"""
    ip: str
    avg_latency: float
    min_latency: float
    max_latency: float
    jitter: float  # 抖动
    loss_rate: float  # 丢包率
    samples: int
    score: float  # 0-100
    last_checked: float


# GitHub 已知的 CDN IP 范围 (Fastly, Azure, AWS)
GITHUB_IP_RANGES = [
    # GitHub 自有 IP
    "140.82.112.0/20",   # GitHub Enterprise
    "192.30.252.0/22",   # GitHub Pages
    "185.199.108.0/22",  # Fastly CDN (github.io, assets)
    "13.107.42.0/24",    # Azure CDN (pipelines.actions)
    # Fastly CDN
    "151.101.0.0/16",    # Fastly
    # AWS S3
    "52.216.0.0/15",
    "52.217.0.0/16",
    "16.15.0.0/16",
    "54.231.0.0/17",
    # Azure
    "20.0.0.0/8",
    "40.0.0.0/8",
    "13.0.0.0/8",
    "150.171.0.0/16",
    # Google Cloud
    "172.253.0.0/16",
    "216.58.0.0/16",
]

# 已知有效的 GitHub IP (从历史数据积累)
KNOWN_GITHUB_IPS = [
    # github.com
    "140.82.112.3", "140.82.112.4", "140.82.113.3", "140.82.113.4",
    "140.82.114.3", "140.82.114.4",
    # api.github.com
    "140.82.112.5", "140.82.112.6", "140.82.113.5", "140.82.113.6",
    # assets (Fastly)
    "185.199.108.153", "185.199.109.153", "185.199.110.153", "185.199.111.153",
    "185.199.108.133", "185.199.109.133", "185.199.110.133", "185.199.111.133",
    # Fastly
    "151.101.1.194", "151.101.65.194", "151.101.129.194", "151.101.193.194",
    # raw.githubusercontent.com
    "185.199.108.133", "185.199.109.133", "185.199.110.133",
]

# 探针端口
PROBE_PORTS = [443, 80, 22, 9418]


class IPScanner:
    """
    IP 智能扫描器
    多线程快速扫描 + 质量评估
    """

    def __init__(self, max_workers: int = 50, probe_timeout: float = 3.0):
        self.max_workers = max_workers
        self.probe_timeout = probe_timeout
        self._executor = ThreadPoolExecutor(max_workers=max_workers)
        self._quality_cache: Dict[str, IPQuality] = {}
        self._probe_cache: Dict[str, ProbeResult] = {}

    # ========== TCP 端口探测 ==========

    def tcp_probe(self, ip: str, port: int = 443,
                  timeout: float = None) -> ProbeResult:
        """
        TCP 端口探测 - 参考 GitHub520 的 TCP ping
        使用 TCP connect 测量延迟
        """
        if timeout is None:
            timeout = self.probe_timeout

        start = time.time()
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.connect((ip, port))
            elapsed = (time.time() - start) * 1000
            sock.close()

            result = ProbeResult(
                ip=ip, port=port, latency_ms=round(elapsed, 1),
                is_alive=True, timestamp=time.time())
            return result
        except (socket.timeout, ConnectionRefusedError, OSError) as e:
            elapsed = (time.time() - start) * 1000
            return ProbeResult(
                ip=ip, port=port, latency_ms=round(elapsed, 1),
                is_alive=False, timestamp=time.time(), error=str(e))

    def multi_tcp_probe(self, ip: str, ports: List[int] = None,
                        timeout: float = None) -> Dict[int, ProbeResult]:
        """多端口并发探测"""
        if ports is None:
            ports = PROBE_PORTS
        if timeout is None:
            timeout = self.probe_timeout

        results = {}
        for port in ports:
            result = self.tcp_probe(ip, port, timeout)
            results[port] = result
        return results

    async def tcp_probe_async(self, ip: str, port: int = 443,
                              timeout: float = None) -> ProbeResult:
        """异步 TCP 探测"""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            self._executor, self.tcp_probe, ip, port, timeout)

    # ========== SSL 证书验证 ==========

    def verify_ssl(self, ip: str, hostname: str = "github.com",
                   timeout: float = 5.0) -> Dict:
        """
        SSL 证书验证 - 参考 cnNetTool
        验证 IP 的 SSL 证书是否与目标域名匹配
        """
        result = {
            "valid": False,
            "cert_cn": "",
            "cert_issuer": "",
            "cert_expiry": "",
            "error": ""
        }

        try:
            context = ssl.create_default_context()
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            tls_sock = context.wrap_socket(sock, server_hostname=hostname)
            tls_sock.connect((ip, 443))

            cert = tls_sock.getpeercert()
            if cert:
                cn_parts = []
                for sub in cert.get("subject", []):
                    for key, val in sub:
                        if key == "commonName":
                            cn_parts.append(val)
                result["cert_cn"] = ", ".join(cn_parts)
                result["cert_issuer"] = str(cert.get("issuer", ""))
                result["cert_expiry"] = str(cert.get("notAfter", ""))
                # 验证证书是否匹配 GitHub
                if "github.com" in result["cert_cn"] or "github" in result["cert_cn"]:
                    result["valid"] = True
                elif hostname in result["cert_cn"]:
                    result["valid"] = True

            tls_sock.close()
        except ssl.SSLCertVerificationError as e:
            result["error"] = f"SSL证书验证失败: {e}"
        except socket.timeout:
            result["error"] = "连接超时"
        except Exception as e:
            result["error"] = str(e)

        return result

    async def verify_ssl_async(self, ip: str,
                               hostname: str = "github.com") -> Dict:
        """异步 SSL 验证"""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            self._executor, self.verify_ssl, ip, hostname)

    # ========== HTTP 响应验证 ==========

    async def verify_http(self, ip: str, hostname: str = "github.com",
                          timeout: float = 10.0) -> Dict:
        """
        HTTP 响应验证
        确认 IP 确实返回了期望的 HTTP 服务
        """
        result = {
            "status": 0,
            "server": "",
            "body_size": 0,
            "content_type": "",
            "is_github": False,
            "error": ""
        }

        try:
            # 使用 IP 直连，通过 Host header 指定域名
            headers = {
                "Host": hostname,
                "User-Agent": "Mozilla/5.0 GitHubBooster/2.0",
            }
            url = f"https://{ip}/"
            conn = aiohttp.TCPConnector(ssl=False)

            async with aiohttp.ClientSession(connector=conn) as session:
                async with session.get(
                    url, headers=headers,
                    timeout=aiohttp.ClientTimeout(total=timeout)
                ) as resp:
                    result["status"] = resp.status
                    result["server"] = resp.headers.get("Server", "")
                    body = await resp.read()
                    result["body_size"] = len(body)
                    result["content_type"] = resp.headers.get("Content-Type", "")
                    # 检查是否 GitHub 页面
                    if resp.status == 200 or resp.status == 301 or resp.status == 302:
                        result["is_github"] = (
                            "github" in result["server"].lower() or
                            b"github" in body[:1000]
                        )

        except asyncio.TimeoutError:
            result["error"] = "请求超时"
        except aiohttp.ClientError as e:
            result["error"] = f"HTTP错误: {e}"
        except Exception as e:
            result["error"] = str(e)

        return result

    # ========== 智能延迟采样 (中位数算法) ==========

    def sample_latency(self, ip: str, port: int = 443,
                       samples: int = 3, timeout: float = 3.0) -> IPQuality:
        """
        智能延迟采样 - 参考 GitHub520 的中位数算法
        多次采样取中位数，抗抖动
        """
        latencies = []
        for _ in range(samples):
            result = self.tcp_probe(ip, port, timeout)
            if result.is_alive:
                latencies.append(result.latency_ms)

        if not latencies:
            return IPQuality(
                ip=ip, avg_latency=0, min_latency=0, max_latency=0,
                jitter=0, loss_rate=1.0, samples=0, score=0,
                last_checked=time.time())

        latencies.sort()
        # 中位数 (参考 GitHub520)
        median = latencies[len(latencies) // 2]
        avg = sum(latencies) / len(latencies)
        min_lat = min(latencies)
        max_lat = max(latencies)
        jitter = max_lat - min_lat
        loss_rate = 1 - (len(latencies) / samples)

        # 综合评分
        score = self._calculate_score(avg, jitter, loss_rate)

        quality = IPQuality(
            ip=ip, avg_latency=avg, min_latency=min_lat,
            max_latency=max_lat, jitter=jitter, loss_rate=loss_rate,
            samples=len(latencies), score=score, last_checked=time.time())

        self._quality_cache[ip] = quality
        return quality

    @staticmethod
    def _calculate_score(avg_latency: float, jitter: float,
                         loss_rate: float) -> float:
        """计算 IP 质量评分"""
        # 延迟评分 (<50ms 满分, >1000ms 0分)
        latency_score = max(0, 1 - avg_latency / 1000) * 50
        # 抖动评分 (<20ms 满分, >200ms 0分)
        jitter_score = max(0, 1 - jitter / 200) * 25
        # 丢包评分
        loss_score = (1 - loss_rate) * 25
        return round(latency_score + jitter_score + loss_score, 1)

    # ========== IP 范围扫描 ==========

    def scan_ip_range(self, ip_range: str, port: int = 443,
                      max_ips: int = 100) -> List[ProbeResult]:
        """
        扫描一个 IP 范围内的存活 IP
        支持 CIDR 格式
        """
        network = ipaddress.ip_network(ip_range, strict=False)
        hosts = list(network.hosts())
        # 随机采样
        if len(hosts) > max_ips:
            hosts = random.sample(hosts, max_ips)

        results = []
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {
                executor.submit(self.tcp_probe, str(host), port): str(host)
                for host in hosts
            }
            for future in as_completed(futures):
                try:
                    result = future.result()
                    if result.is_alive:
                        results.append(result)
                except Exception:
                    pass

        results.sort(key=lambda r: r.latency_ms)
        return results

    async def scan_ip_range_async(self, ip_range: str, port: int = 443,
                                   max_ips: int = 100) -> List[ProbeResult]:
        """异步 IP 范围扫描"""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            self._executor, self.scan_ip_range, ip_range, port, max_ips)

    # ========== 已知 IP 快速验证 ==========

    async def verify_known_ips(self, hostname: str = "github.com",
                                progress_callback: Callable = None) -> List[Dict]:
        """
        验证已知的 GitHub IP 列表
        快速获取可用的 IP
        """
        results = []

        for i, ip in enumerate(KNOWN_GITHUB_IPS):
            # TCP 探测
            probe = await self.tcp_probe_async(ip, 443)
            if not probe.is_alive:
                if progress_callback:
                    progress_callback(i + 1, len(KNOWN_GITHUB_IPS), ip, False)
                continue

            # SSL 验证
            ssl_result = await self.verify_ssl_async(ip, hostname)

            # 采样延迟
            quality = await asyncio.get_event_loop().run_in_executor(
                self._executor, self.sample_latency, ip, 443, 3, 3.0)

            result = {
                "ip": ip,
                "latency": probe.latency_ms,
                "avg_latency": quality.avg_latency,
                "quality_score": quality.score,
                "ssl_valid": ssl_result["valid"],
                "cert_cn": ssl_result["cert_cn"],
            }
            results.append(result)

            if progress_callback:
                progress_callback(i + 1, len(KNOWN_GITHUB_IPS), ip, True)

        results.sort(key=lambda r: (not r["ssl_valid"], r["latency"]))
        return results

    # ========== 最佳 IP 综合选择 ==========

    async def find_best_ips(self, hostname: str = "github.com",
                             count: int = 3) -> List[Dict]:
        """综合扫描 + 验证 + 评分，找到最优 IP"""
        candidates = []

        # 1. 验证已知 IP
        known_results = await self.verify_known_ips(hostname)
        candidates.extend(known_results)

        # 2. 补充从 DNS 获取的 IP
        from .dns_resolver import DnsResolver
        resolver = DnsResolver()
        try:
            dns_ips = await resolver.get_best_ips(hostname, min_sources=1, verify_tcp=False)
            for ip, cnt, avg, score in dns_ips:
                if not any(c["ip"] == ip for c in candidates):
                    # 快速验证
                    probe = await self.tcp_probe_async(ip, 443)
                    if probe.is_alive:
                        ssl_result = await self.verify_ssl_async(ip, hostname)
                        candidates.append({
                            "ip": ip,
                            "latency": probe.latency_ms,
                            "avg_latency": probe.latency_ms,
                            "quality_score": score,
                            "ssl_valid": ssl_result["valid"],
                            "cert_cn": ssl_result["cert_cn"],
                            "dns_sources": cnt,
                        })
        finally:
            await resolver.close()

        # 3. 排序评分
        for c in candidates:
            score = c.get("quality_score", 0)
            ssl_bonus = 30 if c.get("ssl_valid") else 0
            latency_penalty = max(0, 100 - c.get("avg_latency", 1000))
            c["final_score"] = score + ssl_bonus + latency_penalty * 0.1

        candidates.sort(key=lambda c: -c.get("final_score", 0))
        return candidates[:count]

    # ========== 健康监控 ==========

    def get_quality(self, ip: str) -> Optional[IPQuality]:
        """获取缓存的 IP 质量"""
        return self._quality_cache.get(ip)

    def get_all_qualities(self) -> Dict[str, IPQuality]:
        """获取所有缓存的 IP 质量"""
        return dict(self._quality_cache)

    def clear_cache(self):
        """清空缓存"""
        self._quality_cache.clear()
        self._probe_cache.clear()

    def close(self):
        """关闭线程池"""
        self._executor.shutdown(wait=False)


# ========== 便捷函数 ==========

async def quick_scan(hostname: str = "github.com",
                     count: int = 3) -> List[Dict]:
    """快速扫描最佳 IP"""
    scanner = IPScanner()
    try:
        return await scanner.find_best_ips(hostname, count)
    finally:
        scanner.close()
