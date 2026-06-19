# GitHub Booster v2.0 🚀

**全方位 DNS 防污染工具 — 从根源解决 GitHub 断联问题**

## 核心特性

| 特性 | 说明 |
|------|------|
| 🔒 **7层 DNS 解析引擎** | DoH / DoT / UDP / 系统DNS / EDNS / DNSSEC / 自定义 |
| 🧠 **智能共识选举** | 多源交叉验证，自动过滤被污染的 DNS 响应 |
| 📝 **Hosts 智能管理** | 自动备份、更新、恢复，一键写入最优 IP |
| 🔍 **IP 智能扫描** | TCP Ping + SSL 证书验证 + HTTP 响应验证 |
| ⚙️ **系统配置** | DNS 自动切换 / 系统代理设置 / PAC 配置 |
| 🔌 **SNI 绕过检测** | 检测 SNI 阻断并提供解决方案 |
| 🚀 **一键优化** | 全自动诊断 + 修复，小白也能用 |
| 📊 **实时诊断** | 可视化仪表盘，所见即所得 |

## 防污染算法体系

本项目融合了 GitHub 上多个顶级开源项目的核心思路，并加入了独创的增强算法:

### 融合的开源项目

1. **[GitHub520](https://github.com/521xueweihan/GitHub520)** (28.9k⭐)
   - 多源 DoH 并行查询
   - TCP ping 中位数延迟选优
   - 国内 DNS 优先策略

2. **[ineo6/hosts](https://github.com/ineo6/hosts)**
   - 多 DNS Provider 机制
   - LRU 缓存系统
   - 后台持续检测

3. **[cnNetTool](https://github.com/sinspired/cnNetTool)** (sinspired)
   - DNS 服务器测速选优
   - SSL 证书验证
   - 全局 DNS 自动切换

4. **[GitHub-IP-hosts](https://github.com/ittuann/GitHub-IP-hosts)** (ittuann)
   - 多 IP 冗余
   - CI/CD 自动化更新

5. **[TinsFox/github-hosts](https://github.com/TinsFox/github-hosts)**
   - Cloudflare Workers 部署
   - REST API 接口

### 独创增强算法

- **DNS 响应指纹分析**: 识别并过滤伪造的 DNS 响应
- **智能共识选举**: 加权投票 + 来源可信度 + 历史表现
- **IP 历史表现追踪**: 基于成功率、延迟、样本量的综合评分
- **自适应 DNS 选择**: 根据历史表现动态选择最优 DNS 服务器
- **多源交叉验证**: 对比国内外、加密/非加密 DNS 结果差异

## 快速开始

### 方法 1: 直接运行 (推荐)

```bash
# 1. 安装依赖
pip install -r requirements.txt

# 2. 以管理员身份运行
python main.py
```

> **提示**: 建议以 **管理员身份** 运行以获得完整功能
> (Hosts 写入、DNS 设置需要管理员权限)

### 方法 2: 打包为 exe

```bash
pip install pyinstaller
pyinstaller --onefile --windowed --icon=resources/icon.ico main.py
```

## 使用指南

### 一键优化

1. 启动程序
2. 点击 **「🚀 一键优化」**
3. 等待自动完成: 检测污染 → 获取 IP → 写入 Hosts → 刷新 DNS

### 手动操作

| 步骤 | 操作 | 说明 |
|------|------|------|
| 1 | 快速诊断 | 检测当前 DNS 污染状态和连通性 |
| 2 | 解析域名 | 使用多引擎解析 GitHub 域名 |
| 3 | 扫描 IP | 寻找延迟最低、最稳定的 IP |
| 4 | 更新 Hosts | 将最佳 IP 写入系统 Hosts |
| 5 | 配置 DNS | 可选: 切换系统 DNS 到可靠服务器 |

## 技术架构

```
GitHub Booster
├── dns_resolver.py    # 7层 DNS 解析引擎
│   ├── DoH (DNS over HTTPS)
│   ├── DoT (DNS over TLS)
│   ├── UDP 自定义 DNS
│   ├── 系统 DNS
│   ├── DNS 指纹分析
│   ├── 智能共识选举
│   └── IP 历史表现追踪
├── hosts_manager.py   # Hosts 文件管理
│   ├── 自动备份/恢复
│   ├── 智能合并
│   └── 生效验证
├── ip_scanner.py      # IP 智能扫描
│   ├── TCP 多端口探测
│   ├── SSL 证书验证
│   ├── HTTP 响应验证
│   └── 质量评分
├── proxy_manager.py   # 代理/系统配置
│   ├── 系统代理设置
│   ├── DNS 自动切换
│   ├── SNI 阻断检测
│   └── 网络诊断
└── app.py             # GUI 主界面
    ├── 仪表盘
    ├── DNS 解析
    ├── Hosts 管理
    ├── IP 扫描
    └── 系统配置
```

## DNS 污染检测原理

```
用户 DNS 请求
    │
    ├──→ 系统 DNS (可能被污染) ──→ IP_A (可疑)
    │
    ├──→ DoH (Cloudflare) ──────→ IP_B (可信)
    ├──→ DoH (Google) ──────────→ IP_B (可信)
    ├──→ DoH (阿里云) ──────────→ IP_B (可信)
    ├──→ DoT (Quad9) ──────────→ IP_B (可信)
    └──→ UDP (1.1.1.1) ────────→ IP_B (可信)
         ↑
    多源交叉验证

IP_A ≠ IP_B → DNS 污染被证实!
自动选择 IP_B 写入 Hosts
```

## 支持平台

- **Windows** 10/11 (完整支持)
- **Linux** / **macOS**: 可跨平台运行 (部分系统配置功能受限)

## 许可证

MIT License

## 致谢

感谢以下开源项目的启发:
- [521xueweihan/GitHub520](https://github.com/521xueweihan/GitHub520)
- [ineo6/hosts](https://github.com/ineo6/hosts)
- [sinspired/cnNetTool](https://github.com/sinspired/cnNetTool)
- [ittuann/GitHub-IP-hosts](https://github.com/ittuann/GitHub-IP-hosts)
- [TinsFox/github-hosts](https://github.com/TinsFox/github-hosts)
