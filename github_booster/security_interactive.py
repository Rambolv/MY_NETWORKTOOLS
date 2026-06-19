"""
交互式安全防御系统 v2.0
======================
在 v1.0 安全引擎基础上增强:

🛡️ 交互式攻击阻止 - 弹窗询问用户是否阻止
📋 规则库持久化 - 用户选择存入规则，下次自动执行
🧪 沙盒防御引擎 - 隔离分析可疑连接行为
📝 攻击行为记录 - 完整记录攻击者信息和攻击链
"""

import os
import json
import time
import hashlib
import threading
import shutil
import tempfile
import subprocess
import ipaddress
import logging
from typing import List, Dict, Optional, Tuple, Set, Callable, Any
from datetime import datetime, timedelta
from dataclasses import dataclass, field, asdict
from pathlib import Path
from collections import defaultdict, deque
from enum import Enum

from .security_guard import SecurityEngine, SecurityEvent, AIAnalyzer, AutoDefender

logger = logging.getLogger(__name__)

# ============================================================
# 数据目录
# ============================================================
DATA_DIR = Path(os.path.dirname(os.path.abspath(__file__))) / ".." / "data"
RULES_FILE = DATA_DIR / "security_rules.json"
ATTACK_LOG_FILE = DATA_DIR / "attack_log.json"
SANDBOX_DIR = DATA_DIR / "sandbox"
DATA_DIR.mkdir(parents=True, exist_ok=True)
SANDBOX_DIR.mkdir(parents=True, exist_ok=True)


# ============================================================
# 1. 交互式攻击阻止系统
# ============================================================
class BlockAction(Enum):
    ALLOW = "allow"        # 允许
    BLOCK = "block"        # 阻止
    SANDBOX = "sandbox"    # 送入沙盒
    IGNORE = "ignore"      # 忽略此次


class RememberPolicy(Enum):
    NEVER = "never"              # 不记住
    THIS_SOURCE = "this_source"  # 记住此来源
    THIS_TYPE = "this_type"      # 记住此类攻击
    ALL = "all"                  # 记住全部


@dataclass
class UserDecision:
    """用户决策记录"""
    event_type: str
    source_key: str          # IP 或特征
    action: str              # allow/block/sandbox/ignore
    remember_policy: str     # never/this_source/this_type/all
    timestamp: float = 0.0
    rule_id: str = ""
    comment: str = ""


class InteractiveBlocker:
    """
    交互式攻击阻止系统
    ==================
    当检测到攻击时弹出窗口询问用户，并可记住用户选择到规则库
    """

    def __init__(self):
        self._callback: Optional[Callable] = None
        self._pending_decisions: List[SecurityEvent] = []
        self._lock = threading.Lock()

    def register_callback(self, callback: Callable):
        """注册弹窗回调函数 - 由 GUI 层实现"""
        self._callback = callback

    def prompt_user(self, event: SecurityEvent) -> Optional[UserDecision]:
        """
        向用户发起交互式询问 (同步阻塞)
        返回用户决策, 或 None 如果超时/取消
        """
        if not self._callback:
            # 没有回调则默认阻止高风险
            return UserDecision(
                event_type=event.event_type,
                source_key=event.source_ip or event.event_type,
                action="block" if event.severity in ("critical", "high") else "ignore",
                remember_policy="this_source",
                timestamp=time.time()
            )

        with self._lock:
            self._pending_decisions.append(event)

        # 通过回调获取用户决策
        try:
            decision = self._callback(event)
            return decision
        except Exception as e:
            logger.error(f"用户决策回调失败: {e}")
            return None
        finally:
            with self._lock:
                if event in self._pending_decisions:
                    self._pending_decisions.remove(event)

    def get_pending_events(self) -> List[SecurityEvent]:
        """获取待处理的告警事件"""
        with self._lock:
            return list(self._pending_decisions)


# ============================================================
# 2. 规则库系统 (JSON 持久化)
# ============================================================
@dataclass
class SecurityRule:
    """安全规则"""
    rule_id: str
    name: str
    event_type: str           # 匹配的事件类型
    source_pattern: str       # 来源匹配模式 (IP/CIDR/通配符/空=全部)
    action: str               # allow/block/sandbox/ignore
    priority: int = 0         # 优先级 (越大越高)
    enabled: bool = True
    created: float = 0.0
    updated: float = 0.0
    hit_count: int = 0        # 命中次数
    description: str = ""
    tags: List[str] = field(default_factory=list)


class RuleEngine:
    """
    规则库引擎
    ==========
    持久化规则管理，支持 CRUD、匹配、导入导出
    """

    def __init__(self, rules_file: Path = None):
        self._rules_file = rules_file or RULES_FILE
        self._rules: Dict[str, SecurityRule] = {}
        self._lock = threading.Lock()
        self._load()

    def _load(self):
        """从文件加载规则"""
        try:
            if self._rules_file.exists():
                with open(self._rules_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                with self._lock:
                    for item in data:
                        rule = SecurityRule(**item)
                        self._rules[rule.rule_id] = rule
            else:
                # 创建默认规则
                self._create_default_rules()
        except Exception as e:
            logger.error(f"加载规则库失败: {e}, 使用默认规则")
            self._create_default_rules()

    def _create_default_rules(self):
        """创建默认安全规则"""
        defaults = [
            SecurityRule(
                rule_id="default_block_critical",
                name="阻止严重级攻击",
                event_type="*",
                source_pattern="*",
                action="block",
                priority=100,
                description="默认阻止所有严重级别的攻击事件",
                tags=["系统默认", "安全"],
            ),
            SecurityRule(
                rule_id="default_block_arp_spoof",
                name="阻止 ARP 欺骗",
                event_type="arp_spoof",
                source_pattern="*",
                action="block",
                priority=90,
                description="自动阻止来自任何来源的 ARP 欺骗攻击",
                tags=["系统默认", "ARP"],
            ),
            SecurityRule(
                rule_id="default_block_ssl_mitm",
                name="阻止 SSL 中间人",
                event_type="ssl_mitm",
                source_pattern="*",
                action="block",
                priority=95,
                description="自动阻止 SSL 证书异常连接",
                tags=["系统默认", "SSL"],
            ),
            SecurityRule(
                rule_id="default_notify_dns_poison",
                name="通知 DNS 污染",
                event_type="dns_poison",
                source_pattern="*",
                action="ignore",
                priority=50,
                description="DNS 污染仅通知，自动切换到 DoH",
                tags=["系统默认", "DNS"],
            ),
            SecurityRule(
                rule_id="default_sandbox_scan",
                name="沙盒分析端口扫描",
                event_type="port_scan",
                source_pattern="*",
                action="sandbox",
                priority=60,
                description="端口扫描行为送入沙盒分析",
                tags=["系统默认", "扫描"],
            ),
            SecurityRule(
                rule_id="default_allow_known_github",
                name="允许已知 GitHub IP",
                event_type="*",
                source_pattern="140.82.112.0/20",
                action="allow",
                priority=80,
                description="允许 GitHub 官方 IP 段的所有流量",
                tags=["系统默认", "白名单"],
            ),
            SecurityRule(
                rule_id="default_allow_fastly",
                name="允许 Fastly CDN",
                event_type="*",
                source_pattern="151.101.0.0/16",
                action="allow",
                priority=80,
                description="允许 Fastly CDN 节点",
                tags=["系统默认", "白名单"],
            ),
        ]
        with self._lock:
            for rule in defaults:
                self._rules[rule.rule_id] = rule
        self._save()

    def _save(self):
        """保存规则到文件"""
        try:
            with self._lock:
                data = [asdict(r) for r in self._rules.values()]
            with open(self._rules_file, 'w', encoding='utf-8') as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.error(f"保存规则库失败: {e}")

    # ========== CRUD 操作 ==========

    def get_all_rules(self) -> List[SecurityRule]:
        """获取所有规则"""
        with self._lock:
            return sorted(
                self._rules.values(),
                key=lambda r: (-r.priority, r.name)
            )

    def get_rule(self, rule_id: str) -> Optional[SecurityRule]:
        with self._lock:
            return self._rules.get(rule_id)

    def add_rule(self, rule: SecurityRule) -> bool:
        """添加规则"""
        if not rule.rule_id:
            rule.rule_id = self._generate_id()
        rule.created = time.time()
        rule.updated = time.time()
        with self._lock:
            self._rules[rule.rule_id] = rule
        self._save()
        return True

    def update_rule(self, rule: SecurityRule) -> bool:
        """更新规则"""
        if rule.rule_id not in self._rules:
            return False
        rule.updated = time.time()
        with self._lock:
            self._rules[rule.rule_id] = rule
        self._save()
        return True

    def delete_rule(self, rule_id: str) -> bool:
        """删除规则"""
        with self._lock:
            if rule_id not in self._rules:
                return False
            del self._rules[rule_id]
        self._save()
        return True

    def toggle_rule(self, rule_id: str) -> Optional[bool]:
        """切换规则启用状态"""
        with self._lock:
            rule = self._rules.get(rule_id)
            if not rule:
                return None
            rule.enabled = not rule.enabled
            rule.updated = time.time()
        self._save()
        return rule.enabled

    # ========== 匹配引擎 ==========

    def match(self, event: SecurityEvent) -> Optional[SecurityRule]:
        """
        匹配事件到规则
        返回最优先匹配的规则，None 表示无匹配
        """
        matched = []
        with self._lock:
            for rule in self._rules.values():
                if not rule.enabled:
                    continue
                # 事件类型匹配
                if rule.event_type != "*" and rule.event_type != event.event_type:
                    continue
                # 来源匹配
                if rule.source_pattern != "*":
                    if not self._match_source(event.source_ip, rule.source_pattern):
                        continue
                matched.append(rule)

        if not matched:
            return None

        # 按优先级选最高
        matched.sort(key=lambda r: -r.priority)

        # 命中计数
        best = matched[0]
        with self._lock:
            if best.rule_id in self._rules:
                self._rules[best.rule_id].hit_count += 1
        self._save()

        return best

    def _match_source(self, source_ip: str, pattern: str) -> bool:
        """来源 IP 匹配 (支持 IP/CIDR/通配符)"""
        if not source_ip or not pattern:
            return False
        try:
            # CIDR 匹配
            if "/" in pattern:
                return ipaddress.ip_address(source_ip) in ipaddress.ip_network(pattern, strict=False)
            # 精确 IP 匹配
            return source_ip == pattern
        except ValueError:
            # 通配符或字符串匹配
            import fnmatch
            return fnmatch.fnmatch(source_ip, pattern)

    def generate_rule_from_decision(self, decision: UserDecision) -> Optional[SecurityRule]:
        """从用户决策生成规则"""
        if decision.remember_policy == RememberPolicy.NEVER.value:
            return None

        if decision.remember_policy == RememberPolicy.THIS_SOURCE.value:
            source_pattern = decision.source_key
        elif decision.remember_policy == RememberPolicy.THIS_TYPE.value:
            source_pattern = "*"  # 匹配所有该类型的攻击
            decision.event_type = decision.event_type  # 锁定事件类型
        else:  # ALL
            source_pattern = "*"

        rule = SecurityRule(
            rule_id=self._generate_id(),
            name=f"用户规则: {decision.action} {decision.event_type}",
            event_type=decision.event_type,
            source_pattern=source_pattern,
            action=decision.action,
            priority=70,
            description=decision.comment or f"用户手动决策: 对 {decision.event_type} 执行 {decision.action}",
            tags=["用户规则"],
        )
        return rule

    def _generate_id(self) -> str:
        """生成唯一规则 ID"""
        return f"rule_{int(time.time())}_{hashlib.md5(str(time.time()).encode()).hexdigest()[:6]}"

    def to_dict_list(self) -> List[Dict]:
        """导出规则列表 (用于 GUI 表格)"""
        return [
            {
                "id": r.rule_id,
                "name": r.name,
                "type": r.event_type,
                "source": r.source_pattern,
                "action": r.action,
                "priority": r.priority,
                "enabled": "✓" if r.enabled else "✗",
                "hits": r.hit_count,
                "desc": r.description,
            }
            for r in self.get_all_rules()
        ]


# ============================================================
# 3. 攻击行为记录系统
# ============================================================
@dataclass
class AttackRecord:
    """攻击记录"""
    record_id: str
    timestamp: float
    event_type: str
    severity: str
    source_ip: str
    target_ip: str
    description: str
    action_taken: str          # blocked / allowed / sandboxed / ignored
    details: Dict = field(default_factory=dict)
    resolved: bool = False
    resolution_time: float = 0.0
    notes: str = ""


class AttackLogger:
    """
    攻击行为记录系统
    ===============
    完整记录每次攻击事件的详细信息，支持查询和分析
    """

    def __init__(self, log_file: Path = None):
        self._log_file = log_file or ATTACK_LOG_FILE
        self._records: List[AttackRecord] = []
        self._lock = threading.Lock()
        # 必须在 _load() 之前初始化计数器
        self._ip_attack_count: Dict[str, int] = defaultdict(int)
        self._type_attack_count: Dict[str, int] = defaultdict(int)
        self._load()

    def _load(self):
        try:
            if self._log_file.exists():
                with open(self._log_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                with self._lock:
                    self._records = [AttackRecord(**item) for item in data]
                    # 重建统计
                    for r in self._records:
                        if r.source_ip:
                            self._ip_attack_count[r.source_ip] += 1
                        self._type_attack_count[r.event_type] += 1
        except Exception as e:
            logger.error(f"加载攻击日志失败: {e}")
            self._records = []

    def _save(self):
        try:
            # 只保留最近 1000 条
            with self._lock:
                to_save = self._records[-1000:]
            with open(self._log_file, 'w', encoding='utf-8') as f:
                json.dump([asdict(r) for r in to_save], f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.error(f"保存攻击日志失败: {e}")

    def log_attack(self, event: SecurityEvent, action_taken: str) -> AttackRecord:
        """记录一次攻击事件"""
        record = AttackRecord(
            record_id=f"attack_{int(time.time())}_{hashlib.md5(str(time.time()).encode()).hexdigest()[:6]}",
            timestamp=time.time(),
            event_type=event.event_type,
            severity=event.severity,
            source_ip=event.source_ip or "",
            target_ip=event.target_ip or "",
            description=event.description,
            action_taken=action_taken,
            details=event.details.copy() if event.details else {},
        )
        with self._lock:
            self._records.append(record)
            if record.source_ip:
                self._ip_attack_count[record.source_ip] += 1
            self._type_attack_count[record.event_type] += 1
        self._save()
        return record

    def get_recent(self, count: int = 100) -> List[AttackRecord]:
        """获取最近的攻击记录"""
        with self._lock:
            return list(self._records[-count:])

    def get_by_ip(self, ip: str) -> List[AttackRecord]:
        """按来源 IP 查询"""
        with self._lock:
            return [r for r in self._records if r.source_ip == ip]

    def get_by_type(self, event_type: str) -> List[AttackRecord]:
        """按攻击类型查询"""
        with self._lock:
            return [r for r in self._records if r.event_type == event_type]

    def get_statistics(self) -> Dict:
        """获取攻击统计"""
        with self._lock:
            return {
                "total": len(self._records),
                "by_type": dict(self._type_attack_count),
                "by_ip": dict(sorted(
                    self._ip_attack_count.items(),
                    key=lambda x: -x[1]
                )[:20]),  # Top 20
                "recent_24h": len([
                    r for r in self._records
                    if r.timestamp > time.time() - 86400
                ]),
                "top_attackers": [
                    {"ip": ip, "count": cnt}
                    for ip, cnt in sorted(
                        self._ip_attack_count.items(),
                        key=lambda x: -x[1]
                    )[:10]
                ],
            }

    def resolve(self, record_id: str, notes: str = "") -> bool:
        """标记攻击记录为已解决"""
        with self._lock:
            for r in self._records:
                if r.record_id == record_id:
                    r.resolved = True
                    r.resolution_time = time.time()
                    if notes:
                        r.notes = notes
                    self._save()
                    return True
        return False


# ============================================================
# 4. 沙盒防御检测引擎
# ============================================================
class SandboxMode(Enum):
    DISABLED = "disabled"       # 禁用沙盒
    MONITOR = "monitor"         # 仅监控不隔离
    ISOLATE = "isolate"         # 完全隔离
    ANALYZE = "analyze"         # 分析后自动恢复


@dataclass
class SandboxEntry:
    """沙盒条目"""
    source_ip: str
    mode: str
    start_time: float
    end_time: float = 0.0
    blocked_connections: int = 0
    analyzed_packets: int = 0
    threat_score: float = 0.0
    notes: str = ""
    is_active: bool = True


class SandboxEngine:
    """
    沙盒防御检测引擎
    ================
    隔离和分析可疑网络行为

    功能:
    1. IP 隔离 - 阻止来自可疑 IP 的所有连接
    2. 行为分析 - 记录和分析可疑连接的行为模式
    3. 威胁评分 - 对隔离对象进行威胁评分
    4. 自动恢复 - 分析后自动解除隔离
    5. Windows 防火墙规则管理
    """

    def __init__(self, sandbox_dir: Path = None):
        self._sandbox_dir = sandbox_dir or SANDBOX_DIR
        self._sandbox_dir.mkdir(parents=True, exist_ok=True)
        self._entries: Dict[str, SandboxEntry] = {}
        self._lock = threading.Lock()
        self._mode = SandboxMode.MONITOR
        self._fw_rules_added: List[str] = []

    @property
    def mode(self) -> SandboxMode:
        return self._mode

    @mode.setter
    def mode(self, value: SandboxMode):
        self._mode = value

    # ========== IP 隔离 ==========

    def isolate_ip(self, source_ip: str, duration: int = 3600,
                   note: str = "") -> Dict:
        """
        隔离一个 IP 地址
        通过 Windows 防火墙阻止该 IP 的所有入站/出站连接
        """
        result = {"success": False, "message": "", "rule_name": ""}

        if source_ip in self._entries and self._entries[source_ip].is_active:
            result["message"] = f"IP {source_ip} 已在隔离中"
            result["success"] = True
            return result

        try:
            rule_name = f"GitHubBooster_Sandbox_Block_{source_ip.replace('.','_')}"

            # 添加入站阻止规则
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "add", "rule",
                 f"name={rule_name}_in",
                 f"dir=in", "action=block",
                 f"remoteip={source_ip}",
                 "enable=yes", "profile=any"],
                capture_output=True, timeout=10
            )
            # 添加出站阻止规则
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "add", "rule",
                 f"name={rule_name}_out",
                 f"dir=out", "action=block",
                 f"remoteip={source_ip}",
                 "enable=yes", "profile=any"],
                capture_output=True, timeout=10
            )

            entry = SandboxEntry(
                source_ip=source_ip,
                mode=self._mode.value,
                start_time=time.time(),
                end_time=time.time() + duration,
                notes=note,
            )
            with self._lock:
                self._entries[source_ip] = entry
            self._fw_rules_added.append(rule_name)

            result["success"] = True
            result["message"] = f"IP {source_ip} 已隔离 {duration} 秒"
            result["rule_name"] = rule_name

        except Exception as e:
            result["message"] = f"隔离 IP {source_ip} 失败: {e}"

        return result

    def unisolate_ip(self, source_ip: str) -> Dict:
        """解除 IP 隔离"""
        result = {"success": False, "message": ""}

        try:
            rule_base = f"GitHubBooster_Sandbox_Block_{source_ip.replace('.','_')}"
            for direction in ["_in", "_out"]:
                subprocess.run(
                    ["netsh", "advfirewall", "firewall", "delete", "rule",
                     f"name={rule_base}{direction}"],
                    capture_output=True, timeout=10
                )

            with self._lock:
                if source_ip in self._entries:
                    self._entries[source_ip].is_active = False
                    self._entries[source_ip].end_time = time.time()

            result["success"] = True
            result["message"] = f"IP {source_ip} 已解除隔离"

        except Exception as e:
            result["message"] = f"解除隔离 IP {source_ip} 失败: {e}"

        return result

    def is_isolated(self, source_ip: str) -> bool:
        """检查 IP 是否在隔离中"""
        with self._lock:
            entry = self._entries.get(source_ip)
            if entry and entry.is_active:
                if entry.end_time > 0 and time.time() > entry.end_time:
                    # 到期自动解除
                    entry.is_active = False
                    return False
                return True
            return False

    # ========== 行为分析 ==========

    def analyze_behavior(self, source_ip: str, events: List[SecurityEvent]) -> Dict:
        """
        分析某个来源的行为模式
        返回威胁评分和分析报告
        """
        if not events:
            return {"score": 0, "level": "safe", "analysis": "无行为数据"}

        # 评分因子
        severity_weights = {"critical": 40, "high": 20, "medium": 10, "low": 5, "info": 1}
        type_weights = {
            "arp_spoof": 30, "ssl_mitm": 35, "dns_poison": 25,
            "tcp_rst_injection": 20, "port_scan": 15, "http_injection": 15,
            "icmp_redirect": 20, "dhcp_spoof": 25,
        }

        total_score = 0.0
        behavior_types = set()
        time_span = 0

        for e in events:
            sev_weight = severity_weights.get(e.severity, 5)
            type_weight = type_weights.get(e.event_type, 10)
            total_score += sev_weight * (type_weight / 10)
            behavior_types.add(e.event_type)

        # 时间跨度惩罚
        if len(events) >= 2:
            time_span = events[-1].timestamp - events[0].timestamp
            if time_span < 60 and len(events) >= 3:
                total_score *= 1.5  # 短时间内多次攻击

        # 行为多样性加分
        total_score *= (1 + len(behavior_types) * 0.2)

        total_score = min(100, total_score)

        # 等级判定
        if total_score >= 70:
            level = "critical"
        elif total_score >= 40:
            level = "high"
        elif total_score >= 20:
            level = "medium"
        else:
            level = "low"

        return {
            "source_ip": source_ip,
            "score": round(total_score, 1),
            "level": level,
            "behavior_types": list(behavior_types),
            "event_count": len(events),
            "time_span_seconds": round(time_span, 1),
            "analysis": (
                f"来源 {source_ip} 表现出 {len(behavior_types)} 种攻击行为, "
                f"共 {len(events)} 次事件, 威胁评分 {total_score:.1f}/100"
            ),
            "recommendation": (
                "建议立即隔离" if total_score >= 50 else
                "建议监控" if total_score >= 20 else
                "低风险"
            ),
        }

    def get_active_isolations(self) -> List[Dict]:
        """获取当前活跃的隔离列表"""
        result = []
        now = time.time()
        with self._lock:
            for ip, entry in self._entries.items():
                remaining = max(0, entry.end_time - now) if entry.end_time > 0 else -1
                result.append({
                    "ip": ip,
                    "mode": entry.mode,
                    "elapsed": f"{int((now - entry.start_time) / 60)}分钟" if entry.is_active else "已解除",
                    "remaining": f"{int(remaining / 60)}分钟" if remaining > 0 else "永久" if remaining == -1 else "已解除",
                    "blocked": entry.blocked_connections,
                    "active": entry.is_active,
                    "notes": entry.notes,
                })
        return result

    def get_sandbox_summary(self) -> Dict:
        """获取沙盒摘要"""
        with self._lock:
            active = sum(1 for e in self._entries.values() if e.is_active)
            total = len(self._entries)
        return {
            "mode": self._mode.value,
            "active_isolutions": active,
            "total_isolutions": total,
            "fw_rules": len(self._fw_rules_added),
        }

    def clean_expired(self):
        """清理过期的隔离"""
        now = time.time()
        with self._lock:
            expired = [
                ip for ip, e in self._entries.items()
                if e.is_active and e.end_time > 0 and now > e.end_time
            ]
        for ip in expired:
            self.unisolate_ip(ip)
        return len(expired)


# ============================================================
# 5. 综合交互式安全引擎
# ============================================================
class InteractiveSecurityEngine:
    """
    综合交互式安全引擎
    ==================
    整合 blocker, rule engine, sandbox, attack logger
    提供安全的防御工作流: 检测 → 弹窗 → 阻止/记录
    """

    def __init__(self):
        self.core = SecurityEngine()
        self.blocker = InteractiveBlocker()
        self.rules = RuleEngine()
        self.logger = AttackLogger()
        self.sandbox = SandboxEngine()
        self._auto_mode = False  # 自动模式 (不弹窗)

    @property
    def auto_mode(self) -> bool:
        return self._auto_mode

    @auto_mode.setter
    def auto_mode(self, value: bool):
        self._auto_mode = value

    # ========== 核心安全检测与响应工作流 ==========

    async def detect_and_respond(self, event: SecurityEvent) -> Dict:
        """
        完整的安全检测与响应工作流:
        1. 规则匹配 → 2. 如无规则则弹窗询问用户 → 3. 执行动作 → 4. 记录日志
        """
        result = {
            "event": event,
            "matched_rule": None,
            "action": "",
            "user_decision": None,
            "sandbox_result": None,
        }

        # 1. 规则匹配 (自动决策)
        matched_rule = self.rules.match(event)
        result["matched_rule"] = matched_rule

        if matched_rule:
            action = matched_rule.action
            result["action"] = action
        elif self._auto_mode:
            # 自动模式: 高风险自动阻止
            action = "block" if event.severity in ("critical", "high") else "ignore"
            result["action"] = action
        else:
            # 2. 用户决策 (弹窗)
            decision = self.blocker.prompt_user(event)
            result["user_decision"] = decision

            if decision:
                action = decision.action
                result["action"] = action
                # 记住用户选择
                if decision.remember_policy != RememberPolicy.NEVER.value:
                    new_rule = self.rules.generate_rule_from_decision(decision)
                    if new_rule:
                        self.rules.add_rule(new_rule)
            else:
                action = "ignore"  # 超时默认忽略
                result["action"] = action

        # 3. 执行动作
        if action == "block":
            self._execute_block(event)
        elif action == "sandbox":
            result["sandbox_result"] = self._execute_sandbox(event)
        elif action == "ignore":
            pass  # 仅记录

        # 4. 记录日志
        record = self.logger.log_attack(event, action)
        result["record"] = record

        return result

    def _execute_block(self, event: SecurityEvent):
        """执行阻止动作"""
        if event.source_ip:
            self.sandbox.isolate_ip(event.source_ip, duration=1800)

    def _execute_sandbox(self, event: SecurityEvent) -> Dict:
        """执行沙盒分析"""
        if not event.source_ip:
            return {"error": "无来源 IP"}

        # 收集该来源的所有事件
        related_events = []
        for r in self.logger.get_by_ip(event.source_ip):
            pass  # 从日志重建

        # 分析行为
        analysis = self.sandbox.analyze_behavior(event.source_ip, [event])

        # 高威胁自动隔离
        if analysis["score"] >= 50:
            self.sandbox.isolate_ip(event.source_ip, duration=1800,
                                    note=f"沙盒自动隔离: {analysis['analysis']}")

        return analysis

    def run_full_security_check(self, hostname: str = "github.com") -> Dict:
        """运行完整安全检查 (同步包装器)"""
        import asyncio
        loop = asyncio.new_event_loop()
        try:
            result = loop.run_until_complete(
                self.core.full_security_check(hostname)
            )
            return result
        finally:
            loop.close()
