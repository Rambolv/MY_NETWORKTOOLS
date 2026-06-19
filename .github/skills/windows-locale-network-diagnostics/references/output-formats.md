# Windows Ping / Tracert 输出格式对照

## Ping 命令输出

### 中文 (zh-CN)
```
正在 Ping github.com [20.27.177.113] 具有 32 字节的数据:
来自 20.27.177.113 的回复: 字节=32 时间=44ms TTL=48
来自 20.27.177.113 的回复: 字节=32 时间=43ms TTL=48
来自 20.27.177.113 的回复: 字节=32 时间=44ms TTL=48
来自 20.27.177.113 的回复: 字节=32 时间=44ms TTL=48

20.27.177.113 的 Ping 统计信息:
    数据包: 已发送 = 4，已接收 = 4，丢失 = 0 (0% 丢失)，
往返行程的估计时间(以毫秒为单位):
    最短 = 43ms，最长 = 44ms，平均 = 43ms
```

### 英文 (en-US)
```
Pinging github.com [20.27.177.113] with 32 bytes of data:
Reply from 20.27.177.113: bytes=32 time=44ms TTL=48
Reply from 20.27.177.113: bytes=32 time=43ms TTL=48
Reply from 20.27.177.113: bytes=32 time=44ms TTL=48
Reply from 20.27.177.113: bytes=32 time=44ms TTL=48

Ping statistics for 20.27.177.113:
    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 43ms, Maximum = 44ms, Average = 43ms
```

### 关键差异点

| 字段 | 中文 | 英文 |
|------|------|------|
| 标题 | `正在 Ping` | `Pinging` |
| 回复前缀 | `来自 ... 的回复:` | `Reply from` |
| 统计标题 | `... 的 Ping 统计信息:` | `Ping statistics for ...` |
| 丢失 | `丢失 = 0 (0% 丢失)` | `Lost = 0 (0% loss)` |
| 最短 | `最短 = 43ms` | `Minimum = 43ms` |
| 最长 | `最长 = 44ms` | `Maximum = 44ms` |
| 平均 | `平均 = 43ms` | `Average = 43ms` |

---

## Tracert 命令输出

### 中文 (zh-CN)
```
通过最多 30 个跃点跟踪
到 github.com [20.27.177.113] 的路由:

  1    <1 ms    <1 ms    <1 ms 192.168.1.1
  2    10 ms    11 ms    10 ms 10.0.0.1
  3     *        *        *     请求超时。
  4    20 ms    21 ms    20 ms 20.27.177.113
```

### 英文 (en-US)
```
Tracing route to github.com [20.27.177.113]
over a maximum of 30 hops:

  1    <1 ms    <1 ms    <1 ms 192.168.1.1
  2    10 ms    11 ms    10 ms 10.0.0.1
  3     *        *        *     Request timed out.
  4    20 ms    21 ms    20 ms 20.27.177.113
```

### 关键差异点

| 特性 | 说明 |
|------|------|
| 标题行 | 中文以 `通过最多` 开头，英文以 `Tracing` 开头 |
| 跃点行 | **始终以数字编号开头** — 这是最可靠的识别方式 |
| IP 地址 | 始终为 `x.x.x.x` 格式，最后一个 `split()` 字段 |
| 超时 | 中文 `请求超时。`，英文 `Request timed out.` |
| `<1 ms` | 两种语言下格式一致，都是 `<1 ms` |

### 可靠的特征（不随语言变化）

1. **跃点编号** — 每行以数字开头（`1`、`2`、`3`...）
2. **IP 地址格式** — `\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}`
3. **`ms` 关键字** — 延迟值始终带有 `ms` 后缀
4. **三列延迟** — 同一跳的三个探测包的延迟值
