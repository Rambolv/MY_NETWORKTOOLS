---
name: windows-locale-network-diagnostics
description: '修复中文/非英文Windows环境下subprocess调用ping/tracert时因输出格式差异导致的解析崩溃。用于: ValueError(float解析失败), 路由追踪结果异常, 跨平台网络工具兼容性修复。'
user-invocable: true
---

# Windows 区域设置导致的网络诊断解析修复

## 适用场景
- 中文 Windows 系统下 `ping` 命令输出解析崩溃 (`could not convert string to float: '最短'`)
- 非英文 Windows 下 `tracert` 输出解析异常（跳点丢失、显示 `?. *`）
- 需要让 Python `subprocess` 调用的网络诊断工具跨语言环境兼容

## 症状识别

### Ping 解析失败
当用户看到类似以下日志时，即为此问题：

```
[WARNING] Ping 失败: could not convert string to float: '最短'
Ping: 最小=0ms 最大=0ms 平均=0ms
```

### Tracert 解析异常
```
[INFO] 路由追踪结果:
[INFO]    ?. *
[INFO]     ?. *
```

或跳点信息完全丢失，仅显示标题。

---

## 根因分析

### 问题本质
`ping` 和 `tracert` 是 Windows 系统命令，其输出文本**随系统区域设置而变化**。关键差异：

| 区域 | Ping 统计行 | Tracert 超时 |
|------|-----------|-------------|
| 中文 | `最短 = 43ms，最长 = 44ms，平均 = 43ms` | `请求超时。` |
| 英文 | `Minimum = 43ms, Maximum = 44ms, Average = 43ms` | `Request timed out.` |
| 其他 | `最短 = 43ms，最长 = 44ms，平均 = 43ms` (zh-CN) | 各不相同 |

### 常见错误模式

1. **按 `=` 硬分割字符串** — 中文统计行用 `=` 分割后 `parts[0]` 是 `"最短 "`（非数字）
2. **硬编码匹配关键词** — 只匹配 `"平均"` 或 `"Average"`，遗漏了 `"最短"`、`"最小"` 等
3. **对 `<1 ms` 行简单排除** — `'<1' not in line` 导致首跳延迟信息丢失
4. **依赖固定列位置** — 不同语言下 `split()` 后的字段位置完全不同

---

## Ping 解析修复方案

### 修复前的代码（有问题的版本）

```python
for line in ping_result.stdout.split('\n'):
    if "平均" in line or "Average" in line:
        parts = line.split('=')
        if len(parts) >= 3:
            result["min_ms"] = float(parts[0].strip().replace('ms',''))
            result["max_ms"] = float(parts[1].strip().replace('ms',''))
            result["avg_ms"] = float(parts[2].strip().replace('ms',''))
            result["success"] = True
    if "丢失" in line or "loss" in line.lower():
        if "0%" not in line and "0 (" not in line.lower():
            result["loss_rate"] = 1.0
```

### 核心修复策略

**方法：正则表达式提取 `数字+ms`** — 不依赖语言关键词和分割位置。

```python
import re
for line in ping_result.stdout.split('\n'):
    # 匹配所有包含统计关键词的行（多语言兼容）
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
```

### 关键要点
- `re.findall(r'(\d+)\s*ms', line)` 提取出行中**所有**数字 ms 值（按出现顺序：最短/最小 → 最长/最大 → 平均）
- 多种语言关键词 OR 匹配，覆盖中文（最短/最小/平均）和英文（Minimum/Average）
- 保留 `"丢失"/"loss"` 的丢包率检测不变

---

## Tracert 解析修复方案

### 修复前的代码（有问题的版本）

```python
for line in result.stdout.split('\n'):
    if 'ms' in line and '<1' not in line:   # ← 排除了 <1ms 的行
        parts = line.split()
        if len(parts) >= 4:
            hop = {
                "hop": len(hops) + 1,
                "ip": parts[-1] if '.' in parts[-1] else "unknown",
                "latency": parts[0] if parts[0].replace('ms','').strip().isdigit() else "*"
            }
            hops.append(hop)
```

### 核心修复策略

**方法：组合正则 + IP 地址识别 + 行首数字检测。**

```python
import re
hop_num = 0
for line in result.stdout.split('\n'):
    line = line.strip()
    # 跳过标题行和空行（tracert 输出中跃点行以数字开头）
    if not line or not line[0].isdigit():
        continue
    parts = line.split()
    if len(parts) < 2:
        continue
    hop_num += 1
    # 查找行中第一个合法的 IPv4 地址
    ip_addr = "*"
    for p in parts:
        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', p):
            ip_addr = p
            break
    # 提取所有 ms 值（含 <1ms，兼容 <1ms 和 10ms）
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
```

### 关键要点
- **行首数字检测** `line[0].isdigit()` — 所有 tracert 输出中跃点行都以数字编号开头，不依赖语言
- **IP 正则匹配** `r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'` — 精确识别 IP 而非靠列位置
- **`<1ms` 处理** `re.findall(r'(\d+)\s*ms|<1\s*ms', ...)` — 不再排除快速跳点
- **超时处理** — 当没有 ms 值时显示 `*`，兼容所有语言的超时提示

---

## 测试验证

### 模拟不同语言环境

```python
# 中文 ping 输出模拟
cn_ping_output = """20.27.177.113 的 Ping 统计信息:
    数据包: 已发送 = 4，已接收 = 4，丢失 = 0 (0% 丢失)，
往返行程的估计时间(以毫秒为单位):
    最短 = 43ms，最长 = 44ms，平均 = 43ms"""

# 英文 ping 输出模拟
en_ping_output = """Ping statistics for 20.27.177.113:
    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 43ms, Maximum = 44ms, Average = 43ms"""
```

### 在目标系统中直接运行

```bash
# 查看当前系统 ping 输出格式
ping -n 4 github.com

# 查看当前系统 tracert 输出格式
tracert -h 3 github.com
```

### 验证指标
- `result["success"]` 为 `True`
- `result["min_ms"]`、`result["max_ms"]`、`result["avg_ms"]` 均为合理正数
- `hops` 列表中每个跳点都有正确的 `hop`、`ip`、`latency` 字段
- 超时/丢包场景不崩溃

---

## 参考资源

- 修复的目标文件: `github_booster/proxy_manager.py` — `NetworkDiagnostics` 类
- [Python re — Regular expression operations](https://docs.python.org/3/library/re.html)
- Windows tracert 输出格式: 在 cmd 中运行 `tracert /?`
- Windows ping 输出格式: 在 cmd 中运行 `ping /?`
