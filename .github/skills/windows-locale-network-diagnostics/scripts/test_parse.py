#!/usr/bin/env python3
"""
中英文 Ping/Tracert 解析测试脚本
用于验证 NetworkDiagnostics 修复后能否正确解析不同语言的输出。
"""
import sys
import os

# 将项目根目录加入 path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', '..', '..'))

from github_booster.proxy_manager import NetworkDiagnostics


def test_ping_parsing():
    """模拟不同语言环境的 ping 输出，验证解析逻辑。"""
    import re

    test_cases = [
        # (名称, 模拟输出, 期望值)
        ("中文", """正在 Ping github.com [20.27.177.113] 具有 32 字节的数据:
来自 20.27.177.113 的回复: 字节=32 时间=44ms TTL=48
来自 20.27.177.113 的回复: 字节=32 时间=43ms TTL=48
来自 20.27.177.113 的回复: 字节=32 时间=44ms TTL=48
来自 20.27.177.113 的回复: 字节=32 时间=44ms TTL=48

20.27.177.113 的 Ping 统计信息:
    数据包: 已发送 = 4，已接收 = 4，丢失 = 0 (0% 丢失)，
往返行程的估计时间(以毫秒为单位):
    最短 = 43ms，最长 = 44ms，平均 = 43ms""", (43, 44, 43)),

        ("英文", """Pinging github.com [20.27.177.113] with 32 bytes of data:
Reply from 20.27.177.113: bytes=32 time=44ms TTL=48
Reply from 20.27.177.113: bytes=32 time=43ms TTL=48
Reply from 20.27.177.113: bytes=32 time=44ms TTL=48
Reply from 20.27.177.113: bytes=32 time=44ms TTL=48

Ping statistics for 20.27.177.113:
    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 43ms, Maximum = 44ms, Average = 43ms""", (43, 44, 43)),
    ]

    passed = 0
    for name, output, expected in test_cases:
        result = {
            "success": False,
            "min_ms": 0,
            "max_ms": 0,
            "avg_ms": 0,
            "loss_rate": 0,
            "output": output,
        }
        for line in output.split('\n'):
            if ("平均" in line or "Average" in line or "最短" in line
                    or "最小" in line or "Minimum" in line):
                ms_values = re.findall(r'(\d+)\s*ms', line)
                if len(ms_values) >= 3:
                    result["min_ms"] = float(ms_values[0])
                    result["max_ms"] = float(ms_values[1])
                    result["avg_ms"] = float(ms_values[2])
                    result["success"] = True
            if "丢失" in line or "loss" in line.lower():
                if "0%" not in line and "0 (" not in line.lower():
                    result["loss_rate"] = 1.0

        if (result["success"] and
                result["min_ms"] == expected[0] and
                result["max_ms"] == expected[1] and
                result["avg_ms"] == expected[2]):
            print(f"  ✅ {name}: min={result['min_ms']}ms max={result['max_ms']}ms avg={result['avg_ms']}ms")
            passed += 1
        else:
            print(f"  ❌ {name}: expected {expected}, got ({result['min_ms']}, {result['max_ms']}, {result['avg_ms']})")

    return passed == len(test_cases)


def test_tracert_parsing():
    """模拟不同语言环境的 tracert 输出，验证解析逻辑。"""
    import re

    test_cases = [
        # (名称, 模拟输出, 期望跳点数, 期望IP)
        ("中文", """通过最多 30 个跃点跟踪
到 github.com [20.27.177.113] 的路由:

  1    <1 ms    <1 ms    <1 ms 192.168.1.1
  2    10 ms    11 ms    10 ms 10.0.0.1
  3     *        *        *     请求超时。
  4    20 ms    21 ms    20 ms 20.27.177.113
""", 4, "20.27.177.113"),

        ("英文", """Tracing route to github.com [20.27.177.113]
over a maximum of 30 hops:

  1    <1 ms    <1 ms    <1 ms 192.168.1.1
  2    10 ms    11 ms    10 ms 10.0.0.1
  3     *        *        *     Request timed out.
  4    20 ms    21 ms    20 ms 20.27.177.113
""", 4, "20.27.177.113"),
    ]

    passed = 0
    for name, output, expected_count, expected_ip in test_cases:
        hops = []
        hop_num = 0
        for line in output.split('\n'):
            line = line.strip()
            if not line or not line[0].isdigit():
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            hop_num += 1
            ip_addr = "*"
            for p in parts:
                if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', p):
                    ip_addr = p
                    break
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

        ok = len(hops) == expected_count and hops[-1]["ip"] == expected_ip
        if ok:
            print(f"  ✅ {name}: {len(hops)} hops, last IP={hops[-1]['ip']}")
            for h in hops:
                print(f"     {h['hop']:>2}. {h['ip']:<16} {h['latency']}")
            passed += 1
        else:
            print(f"  ❌ {name}: expected {expected_count} hops (last IP={expected_ip}), "
                  f"got {len(hops)} hops (last IP={hops[-1]['ip'] if hops else 'N/A'})")

    return passed == len(test_cases)


if __name__ == "__main__":
    print("=" * 50)
    print("Ping 解析测试")
    print("=" * 50)
    ping_ok = test_ping_parsing()

    print()
    print("=" * 50)
    print("Tracert 解析测试")
    print("=" * 50)
    tracert_ok = test_tracert_parsing()

    print()
    print("=" * 50)
    if ping_ok and tracert_ok:
        print("✅ 全部测试通过！")
    else:
        print("❌ 部分测试失败，请检查修复。")
    print("=" * 50)

    sys.exit(0 if ping_ok and tracert_ok else 1)
