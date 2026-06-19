"""
GitHub Booster GUI 主界面
=========================
综合管理界面，集成所有功能模块
"""

import os
import sys
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog, simpledialog
import asyncio
import threading
import time
import json
from datetime import datetime
from typing import Optional, Dict, List, Callable
import logging

# 导入内部模块
from .dns_resolver import DnsResolver, GITHUB_DOMAINS, DNS_SERVERS, quick_detect, quick_resolve
from .hosts_manager import HostsManager, check_hosts_status
from .ip_scanner import IPScanner
from .proxy_manager import SystemProxyManager, SystemDNSManager, NetworkDiagnostics, SNIBypass
from .security_guard import SecurityEngine, ARPGuard, SSLGuard, AIAnalyzer, AutoDefender, SecurityEvent
from .security_interactive import (
    InteractiveSecurityEngine, RuleEngine, AttackLogger, SandboxEngine,
    SecurityRule, AttackRecord, BlockAction, RememberPolicy, SandboxMode
)

logger = logging.getLogger(__name__)

# 配置 logging 输出到控制台
_log_console = logging.StreamHandler(sys.stdout)
_log_console.setFormatter(logging.Formatter("[%(asctime)s] [%(levelname)s] %(message)s", datefmt="%H:%M:%S"))
_log_console.setLevel(logging.INFO)
logger.addHandler(_log_console)
logger.setLevel(logging.INFO)
# 抑制 aiohttp 的调试日志
logging.getLogger("aiohttp").setLevel(logging.WARNING)


class AsyncExecutor:
    """异步任务执行器 - 每个任务独立事件循环，避免冲突"""

    def __init__(self, root: tk.Tk):
        self.root = root

    def run(self, coro, callback: Callable = None):
        """在后台线程执行协程 - 每个任务创建独立的事件循环"""
        def _run():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                result = loop.run_until_complete(coro)
                if callback:
                    self.root.after(0, lambda r=result: self._safe_callback(callback, r))
            except Exception as e:
                logger.error(f"异步执行失败: {e}", exc_info=True)
                if callback:
                    self.root.after(0, lambda: self._safe_callback(callback, None))
            finally:
                try:
                    loop.close()
                except Exception:
                    pass
        threading.Thread(target=_run, daemon=True).start()

    def _safe_callback(self, callback, result):
        """安全调用回调，防御 None 和类型错误"""
        try:
            callback(result)
        except Exception as e:
            logger.error(f"回调执行失败: {e}", exc_info=True)


class GitHubBoosterApp:
    """主应用类"""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("GitHub Booster v2.0 - 全方位 DNS 防污染工具")
        self.root.geometry("1000x720")
        self.root.minsize(800, 600)

        # 设置图标
        try:
            self.root.iconbitmap(default=os.path.join(
                os.path.dirname(__file__), "..", "resources", "icon.ico"))
        except Exception:
            pass

        # 异步执行器
        self.executor = AsyncExecutor(root)

        # 核心模块
        self.dns_resolver = DnsResolver()
        self.hosts_manager = HostsManager()
        self.ip_scanner = IPScanner()
        self.proxy_manager = SystemProxyManager()
        self.dns_manager = SystemDNSManager()
        self.diag = NetworkDiagnostics()
        self.sni = SNIBypass()
        self.security_engine = SecurityEngine()
        self.interactive_security = InteractiveSecurityEngine()
        # 注册弹窗回调
        self.interactive_security.blocker.register_callback(self._on_security_alert)
        # 存储最后一次推荐的 IP 映射 (用于直接写入 Hosts)
        self._last_recommended_mapping: Dict[str, List[str]] = {}

        # 状态变量
        self.status_var = tk.StringVar(value="就绪")
        self.progress_var = tk.DoubleVar(value=0)
        self.is_admin = self.hosts_manager.is_admin()

        # 构建 UI
        self._build_ui()

        # 启动时检查状态
        self.root.after(500, self._initial_check)

    def _build_ui(self):
        """构建用户界面"""
        # 创建主框架
        self._create_menu()
        self._create_toolbar()
        self._create_notebook()
        self._create_statusbar()

    def _create_menu(self):
        """创建菜单栏"""
        menubar = tk.Menu(self.root)

        # 文件菜单
        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="导出诊断报告", command=self._export_report)
        file_menu.add_separator()
        file_menu.add_command(label="退出", command=self.root.quit)
        menubar.add_cascade(label="文件", menu=file_menu)

        # 操作菜单
        action_menu = tk.Menu(menubar, tearoff=0)
        action_menu.add_command(label="一键优化", command=self._one_click_optimize)
        action_menu.add_command(label="快速诊断", command=self._quick_diagnose)
        action_menu.add_separator()
        action_menu.add_command(label="刷新 DNS 缓存", command=self._flush_dns)
        menubar.add_cascade(label="操作", menu=action_menu)

        # 帮助菜单
        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="关于", command=self._show_about)
        help_menu.add_command(label="使用说明", command=self._show_help)
        menubar.add_cascade(label="帮助", menu=help_menu)

        self.root.config(menu=menubar)

    def _create_toolbar(self):
        """创建工具栏"""
        toolbar = ttk.Frame(self.root, padding=2)
        toolbar.pack(fill=tk.X, side=tk.TOP)

        ttk.Button(toolbar, text="🚀 一键优化",
                   command=self._one_click_optimize).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="🔍 快速诊断",
                   command=self._quick_diagnose).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="🔄 刷新 DNS",
                   command=self._flush_dns).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="📋 导出报告",
                   command=self._export_report).pack(side=tk.LEFT, padx=2)

        # 管理员状态
        admin_text = "✓ 管理员" if self.is_admin else "✗ 非管理员(功能受限)"
        self.admin_label = ttk.Label(
            toolbar, text=admin_text,
            foreground="green" if self.is_admin else "red")
        self.admin_label.pack(side=tk.RIGHT, padx=5)

    def _create_notebook(self):
        """创建选项卡"""
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        # 各选项卡
        self._create_dashboard_tab()
        self._create_dns_tab()
        self._create_hosts_tab()
        self._create_scan_tab()
        self._create_security_tab()
        self._create_rules_tab()
        self._create_attack_log_tab()
        self._create_sandbox_tab()
        self._create_proxy_tab()
        self._create_log_tab()

    def _create_dashboard_tab(self):
        """仪表盘选项卡"""
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text="📊 仪表盘")

        # 状态卡片区域
        cards_frame = ttk.Frame(frame)
        cards_frame.pack(fill=tk.X, padx=10, pady=10)

        # 状态卡片
        self._create_status_card(cards_frame, "DNS 状态", "未检测", 0, 0)
        self._create_status_card(cards_frame, "Hosts 状态", "未检测", 0, 1)
        self._create_status_card(cards_frame, "代理状态", "未检测", 0, 2)
        self._create_status_card(cards_frame, "连通性", "未检测", 0, 3)

        # 快速操作区域
        quick_frame = ttk.LabelFrame(frame, text="快速操作", padding=10)
        quick_frame.pack(fill=tk.X, padx=10, pady=5)

        ttk.Button(quick_frame, text="1. 检测 DNS 污染",
                   command=self._detect_pollution).pack(side=tk.LEFT, padx=5)
        ttk.Button(quick_frame, text="2. 获取最佳 IP",
                   command=self._fetch_best_ips).pack(side=tk.LEFT, padx=5)
        ttk.Button(quick_frame, text="3. 更新 Hosts 文件",
                   command=self._update_hosts).pack(side=tk.LEFT, padx=5)
        ttk.Button(quick_frame, text="4. 测试连通性",
                   command=self._test_connectivity).pack(side=tk.LEFT, padx=5)

        # 诊断结果
        result_frame = ttk.LabelFrame(frame, text="诊断结果", padding=10)
        result_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        self.dashboard_text = scrolledtext.ScrolledText(
            result_frame, height=15, font=("Consolas", 9))
        self.dashboard_text.pack(fill=tk.BOTH, expand=True)
        self.dashboard_text.insert(tk.END, "欢迎使用 GitHub Booster v2.0\n\n")
        self.dashboard_text.insert(tk.END, "请点击「快速诊断」按钮开始检测，或点击「一键优化」自动完成所有操作。\n\n")
        self.dashboard_text.insert(tk.END, f"管理员权限: {'✓ 是' if self.is_admin else '✗ 否 (建议以管理员身份运行)'}\n")
        self.dashboard_text.config(state=tk.DISABLED)

    def _create_status_card(self, parent, title, value, row, col):
        """创建状态卡片"""
        card = ttk.Frame(parent, relief=tk.RIDGE, borderwidth=2, padding=10)
        card.grid(row=row, column=col, padx=5, pady=5, sticky="nsew")
        parent.grid_columnconfigure(col, weight=1)

        ttk.Label(card, text=title, font=("", 10, "bold")).pack()
        value_label = ttk.Label(card, text=value, font=("", 12))
        value_label.pack(pady=5)

        # 存储引用
        key = f"card_{title}"
        setattr(self, key, value_label)

    def _create_dns_tab(self):
        """DNS 解析选项卡"""
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text="🌐 DNS 解析")

        # 控制区域
        control = ttk.Frame(frame)
        control.pack(fill=tk.X, padx=5, pady=5)

        ttk.Label(control, text="域名:").pack(side=tk.LEFT)
        self.dns_domain_var = tk.StringVar(value="github.com")
        ttk.Entry(control, textvariable=self.dns_domain_var,
                  width=30).pack(side=tk.LEFT, padx=5)
        ttk.Button(control, text="检测污染",
                   command=self._detect_pollution).pack(side=tk.LEFT, padx=2)
        ttk.Button(control, text="解析域名",
                   command=self._resolve_domain).pack(side=tk.LEFT, padx=2)
        ttk.Button(control, text="批量解析全部",
                   command=self._batch_resolve).pack(side=tk.LEFT, padx=2)
        ttk.Button(control, text="✏️ 写入 Hosts",
                   command=self._write_recommended_to_hosts).pack(side=tk.LEFT, padx=2)

        # DNS 服务器列表
        server_frame = ttk.LabelFrame(frame, text="DNS 服务器状态", padding=5)
        server_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        columns = ("名称", "主DNS", "区域", "DoH", "DoT", "可靠性")
        self.dns_tree = ttk.Treeview(server_frame, columns=columns,
                                     show="headings", height=8)
        for col in columns:
            self.dns_tree.heading(col, text=col)
            self.dns_tree.column(col, width=100)

        scrollbar = ttk.Scrollbar(server_frame, orient=tk.VERTICAL,
                                  command=self.dns_tree.yview)
        self.dns_tree.configure(yscrollcommand=scrollbar.set)

        self.dns_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # 填充 DNS 服务器
        for s in DNS_SERVERS:
            doh = "✓" if s.is_doh else "✗"
            dot = "✓" if s.is_dot else "✗"
            reliability = f"{s.reliability*100:.0f}%" if s.success_count > 0 else "未测"
            self.dns_tree.insert("", tk.END, values=(
                s.name, s.primary, s.region, doh, dot, reliability))

        # 结果区域
        result_frame = ttk.LabelFrame(frame, text="解析结果", padding=5)
        result_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        self.dns_result_text = scrolledtext.ScrolledText(
            result_frame, height=10, font=("Consolas", 9))
        self.dns_result_text.pack(fill=tk.BOTH, expand=True)

    def _create_hosts_tab(self):
        """Hosts 管理选项卡"""
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text="📝 Hosts 管理")

        # 控制区域
        control = ttk.Frame(frame)
        control.pack(fill=tk.X, padx=5, pady=5)

        ttk.Button(control, text="更新 Hosts",
                   command=self._update_hosts).pack(side=tk.LEFT, padx=2)
        ttk.Button(control, text="查看当前 Hosts",
                   command=self._view_hosts).pack(side=tk.LEFT, padx=2)
        ttk.Button(control, text="清除 Booster 条目",
                   command=self._clear_hosts).pack(side=tk.LEFT, padx=2)
        ttk.Button(control, text="备份 Hosts",
                   command=self._backup_hosts).pack(side=tk.LEFT, padx=2)
        ttk.Button(control, text="恢复备份",
                   command=self._restore_hosts).pack(side=tk.LEFT, padx=2)
        ttk.Button(control, text="验证生效",
                   command=self._verify_hosts).pack(side=tk.LEFT, padx=2)

        # Hosts 内容
        content_frame = ttk.LabelFrame(frame, text="Hosts 文件内容", padding=5)
        content_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        self.hosts_text = scrolledtext.ScrolledText(
            content_frame, font=("Consolas", 9))
        self.hosts_text.pack(fill=tk.BOTH, expand=True)

    def _create_scan_tab(self):
        """IP 扫描选项卡"""
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text="🔍 IP 扫描")

        # 控制
        control = ttk.Frame(frame)
        control.pack(fill=tk.X, padx=5, pady=5)

        ttk.Label(control, text="域名:").pack(side=tk.LEFT)
        self.scan_domain_var = tk.StringVar(value="github.com")
        ttk.Entry(control, textvariable=self.scan_domain_var,
                  width=25).pack(side=tk.LEFT, padx=5)
        ttk.Button(control, text="扫描最佳 IP",
                   command=self._scan_ips).pack(side=tk.LEFT, padx=2)
        ttk.Button(control, text="验证已知 IP",
                   command=self._verify_known).pack(side=tk.LEFT, padx=2)

        # 结果表格
        columns = ("IP", "延迟(ms)", "SSL", "评分", "来源")
        self.scan_tree = ttk.Treeview(frame, columns=columns,
                                      show="headings", height=10)
        for col in columns:
            self.scan_tree.heading(col, text=col)
            self.scan_tree.column(col, width=120)

        scrollbar = ttk.Scrollbar(frame, orient=tk.VERTICAL,
                                  command=self.scan_tree.yview)
        self.scan_tree.configure(yscrollcommand=scrollbar.set)
        self.scan_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 5))

    def _create_security_tab(self):
        """网络安全选项卡"""
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text="🛡️ 安全防护")

        # 控制区域
        control = ttk.Frame(frame)
        control.pack(fill=tk.X, padx=5, pady=5)

        ttk.Button(control, text="🔍 全面安全检查",
                   command=self._full_security_check).pack(side=tk.LEFT, padx=2)
        ttk.Button(control, text="🛡️ SSL 证书验证",
                   command=self._check_ssl).pack(side=tk.LEFT, padx=2)
        ttk.Button(control, text="📡 ARP 欺骗检测",
                   command=self._check_arp).pack(side=tk.LEFT, padx=2)
        ttk.Button(control, text="🚨 启动实时监控",
                   command=self._start_security_monitor).pack(side=tk.LEFT, padx=2)

        # 安全评分
        score_frame = ttk.LabelFrame(frame, text="安全评分", padding=10)
        score_frame.pack(fill=tk.X, padx=5, pady=5)

        self.security_score_label = ttk.Label(
            score_frame, text="等待检测", font=("", 16, "bold"))
        self.security_score_label.pack()

        self.security_status_label = ttk.Label(
            score_frame, text="点击「全面安全检查」开始", font=("", 10))
        self.security_status_label.pack()

        # 检测结果
        result_frame = ttk.LabelFrame(frame, text="检测结果", padding=5)
        result_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        columns = ("检测项", "状态", "详情", "建议")
        self.security_tree = ttk.Treeview(result_frame, columns=columns,
                                          show="headings", height=10)
        for col in columns:
            self.security_tree.heading(col, text=col)
            self.security_tree.column(col, width=120)
        self.security_tree.column("详情", width=300)
        self.security_tree.column("建议", width=250)

        scrollbar = ttk.Scrollbar(result_frame, orient=tk.VERTICAL,
                                  command=self.security_tree.yview)
        self.security_tree.configure(yscrollcommand=scrollbar.set)
        self.security_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

    def _create_rules_tab(self):
        """规则库管理选项卡"""
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text="📋 规则库")

        # 工具栏
        toolbar = ttk.Frame(frame)
        toolbar.pack(fill=tk.X, padx=5, pady=5)

        ttk.Button(toolbar, text="🔄 刷新规则",
                   command=self._refresh_rules).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="➕ 添加规则",
                   command=self._add_rule_dialog).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="✏️ 编辑选中",
                   command=self._edit_rule).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="🗑️ 删除选中",
                   command=self._delete_rule).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="🔄 切换启用",
                   command=self._toggle_rule).pack(side=tk.LEFT, padx=2)

        # 规则表格
        columns = ("名称", "事件类型", "来源", "动作", "优先级", "启用", "命中", "描述")
        self.rules_tree = ttk.Treeview(frame, columns=columns,
                                       show="headings", height=15)
        for col in columns:
            self.rules_tree.heading(col, text=col)
        self.rules_tree.column("名称", width=150)
        self.rules_tree.column("事件类型", width=100)
        self.rules_tree.column("来源", width=140)
        self.rules_tree.column("动作", width=80)
        self.rules_tree.column("优先级", width=60)
        self.rules_tree.column("启用", width=50)
        self.rules_tree.column("命中", width=50)
        self.rules_tree.column("描述", width=250)

        scrollbar = ttk.Scrollbar(frame, orient=tk.VERTICAL,
                                  command=self.rules_tree.yview)
        self.rules_tree.configure(yscrollcommand=scrollbar.set)
        self.rules_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 5))

    def _create_attack_log_tab(self):
        """攻击日志选项卡"""
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text="📜 攻击日志")

        # 工具栏
        toolbar = ttk.Frame(frame)
        toolbar.pack(fill=tk.X, padx=5, pady=5)

        ttk.Button(toolbar, text="🔄 刷新日志",
                   command=self._refresh_attack_log).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="📊 统计信息",
                   command=self._show_attack_stats).pack(side=tk.LEFT, padx=2)
        ttk.Button(toolbar, text="✅ 标记已解决",
                   command=self._resolve_attack).pack(side=tk.LEFT, padx=2)
        ttk.Label(toolbar, text=" 搜索 IP:").pack(side=tk.LEFT, padx=5)
        self.attack_search_var = tk.StringVar()
        ttk.Entry(toolbar, textvariable=self.attack_search_var,
                  width=20).pack(side=tk.LEFT)
        ttk.Button(toolbar, text="搜索",
                   command=self._search_attack_log).pack(side=tk.LEFT, padx=2)

        # 日志表格
        columns = ("时间", "类型", "严重度", "来源 IP", "动作", "描述")
        self.attack_tree = ttk.Treeview(frame, columns=columns,
                                        show="headings", height=15)
        for col in columns:
            self.attack_tree.heading(col, text=col)
        self.attack_tree.column("时间", width=140)
        self.attack_tree.column("类型", width=100)
        self.attack_tree.column("严重度", width=70)
        self.attack_tree.column("来源 IP", width=130)
        self.attack_tree.column("动作", width=80)
        self.attack_tree.column("描述", width=300)

        scrollbar = ttk.Scrollbar(frame, orient=tk.VERTICAL,
                                  command=self.attack_tree.yview)
        self.attack_tree.configure(yscrollcommand=scrollbar.set)
        self.attack_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 5))

    def _create_sandbox_tab(self):
        """沙盒防御选项卡"""
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text="🧪 沙盒防御")

        # 状态
        status_frame = ttk.LabelFrame(frame, text="沙盒状态", padding=10)
        status_frame.pack(fill=tk.X, padx=5, pady=5)

        ttk.Label(status_frame, text="工作模式:").grid(row=0, column=0, sticky=tk.W)
        self.sandbox_mode_var = tk.StringVar(value="monitor")
        ttk.Combobox(status_frame, textvariable=self.sandbox_mode_var,
                     values=["disabled", "monitor", "isolate", "analyze"],
                     width=15, state="readonly").grid(row=0, column=1, padx=5)
        ttk.Button(status_frame, text="应用",
                   command=self._set_sandbox_mode).grid(row=0, column=2, padx=5)

        self.sandbox_info_label = ttk.Label(status_frame, text="等待数据")
        self.sandbox_info_label.grid(row=1, column=0, columnspan=3, pady=5)

        # 隔离列表
        list_frame = ttk.LabelFrame(frame, text="当前隔离列表", padding=5)
        list_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        columns = ("来源 IP", "模式", "已隔离", "剩余时间", "阻止连接", "备注")
        self.sandbox_tree = ttk.Treeview(list_frame, columns=columns,
                                         show="headings", height=10)
        for col in columns:
            self.sandbox_tree.heading(col, text=col)
        self.sandbox_tree.column("来源 IP", width=130)
        self.sandbox_tree.column("模式", width=80)
        self.sandbox_tree.column("已隔离", width=80)
        self.sandbox_tree.column("剩余时间", width=80)
        self.sandbox_tree.column("阻止连接", width=80)
        self.sandbox_tree.column("备注", width=200)

        scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL,
                                  command=self.sandbox_tree.yview)
        self.sandbox_tree.configure(yscrollcommand=scrollbar.set)
        self.sandbox_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # 操作按钮
        btn_frame = ttk.Frame(frame)
        btn_frame.pack(fill=tk.X, padx=5, pady=5)

        ttk.Button(btn_frame, text="🔄 刷新",
                   command=self._refresh_sandbox).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_frame, text="🔓 解除选中隔离",
                   command=self._unisolate_ip).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_frame, text="🔒 手动隔离 IP",
                   command=self._manual_isolate).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_frame, text="🧹 清理过期",
                   command=self._clean_sandbox).pack(side=tk.LEFT, padx=2)

    def _create_proxy_tab(self):
        """代理/网络配置选项卡"""
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text="⚙️ 系统配置")

        # 系统 DNS
        dns_frame = ttk.LabelFrame(frame, text="系统 DNS 设置", padding=10)
        dns_frame.pack(fill=tk.X, padx=10, pady=5)

        ttk.Label(dns_frame, text="首选 DNS:").grid(row=0, column=0, sticky=tk.W)
        self.dns_primary_var = tk.StringVar(value="1.1.1.1")
        ttk.Entry(dns_frame, textvariable=self.dns_primary_var,
                  width=20).grid(row=0, column=1, padx=5)

        ttk.Label(dns_frame, text="备用 DNS:").grid(row=1, column=0, sticky=tk.W)
        self.dns_secondary_var = tk.StringVar(value="8.8.8.8")
        ttk.Entry(dns_frame, textvariable=self.dns_secondary_var,
                  width=20).grid(row=1, column=1, padx=5)

        ttk.Button(dns_frame, text="设置 DNS",
                   command=self._set_system_dns).grid(row=0, column=2, padx=5)
        ttk.Button(dns_frame, text="恢复自动",
                   command=self._reset_dns).grid(row=1, column=2, padx=5)

        # 系统代理
        proxy_frame = ttk.LabelFrame(frame, text="系统代理设置", padding=10)
        proxy_frame.pack(fill=tk.X, padx=10, pady=5)

        ttk.Label(proxy_frame, text="代理服务器:").grid(row=0, column=0, sticky=tk.W)
        self.proxy_server_var = tk.StringVar(value="127.0.0.1")
        ttk.Entry(proxy_frame, textvariable=self.proxy_server_var,
                  width=20).grid(row=0, column=1, padx=5)

        ttk.Label(proxy_frame, text="端口:").grid(row=0, column=2, sticky=tk.W)
        self.proxy_port_var = tk.StringVar(value="7890")
        ttk.Entry(proxy_frame, textvariable=self.proxy_port_var,
                  width=8).grid(row=0, column=3, padx=5)

        ttk.Button(proxy_frame, text="设置代理",
                   command=self._set_proxy).grid(row=0, column=4, padx=5)
        ttk.Button(proxy_frame, text="取消代理",
                   command=self._disable_proxy).grid(row=1, column=4, padx=5)

        # 网络诊断
        diag_frame = ttk.LabelFrame(frame, text="网络诊断", padding=10)
        diag_frame.pack(fill=tk.X, padx=10, pady=5)

        ttk.Button(diag_frame, text="Ping GitHub",
                   command=self._ping_test).pack(side=tk.LEFT, padx=2)
        ttk.Button(diag_frame, text="端口检测",
                   command=self._port_test).pack(side=tk.LEFT, padx=2)
        ttk.Button(diag_frame, text="SNI 阻断检测",
                   command=self._sni_test).pack(side=tk.LEFT, padx=2)
        ttk.Button(diag_frame, text="路由追踪",
                   command=self._traceroute).pack(side=tk.LEFT, padx=2)

    def _create_log_tab(self):
        """日志选项卡"""
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text="📋 运行日志")

        control = ttk.Frame(frame)
        control.pack(fill=tk.X, padx=5, pady=5)

        ttk.Button(control, text="清空日志",
                   command=self._clear_log).pack(side=tk.LEFT)

        self.log_text = scrolledtext.ScrolledText(
            frame, font=("Consolas", 9), state=tk.DISABLED)
        self.log_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

    def _create_statusbar(self):
        """创建状态栏"""
        statusbar = ttk.Frame(self.root)
        statusbar.pack(fill=tk.X, side=tk.BOTTOM)

        self.status_label = ttk.Label(statusbar, textvariable=self.status_var,
                                       relief=tk.SUNKEN, anchor=tk.W)
        self.status_label.pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.progress = ttk.Progressbar(statusbar, variable=self.progress_var,
                                        length=200, mode='determinate')
        self.progress.pack(side=tk.RIGHT, padx=5)

    # ========== 日志系统 ==========

    def log(self, message: str, level: str = "INFO"):
        """写入日志 (GUI + 控制台)"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        log_line = f"[{timestamp}] [{level}] {message}\n"

        # 输出到 GUI 日志框
        self.log_text.config(state=tk.NORMAL)
        self.log_text.insert(tk.END, log_line)
        self.log_text.see(tk.END)
        self.log_text.config(state=tk.DISABLED)

        # 也显示在仪表盘
        self._append_dashboard(f"{log_line}")

        # 输出到控制台 (命令行可见)
        console_prefix = {
            "CRITICAL": "\033[91m", "ERROR": "\033[91m",
            "WARNING": "\033[93m",
            "INFO": "\033[92m", "DEBUG": "\033[94m"
        }.get(level, "")
        console_text = f"[{timestamp}] [{level}] {message}"
        if console_prefix:
            console_text = f"{console_prefix}{console_text}\033[0m"
        print(console_text, flush=True)

    def _append_dashboard(self, text: str):
        """追加仪表盘文本"""
        self.dashboard_text.config(state=tk.NORMAL)
        self.dashboard_text.insert(tk.END, text)
        self.dashboard_text.see(tk.END)
        self.dashboard_text.config(state=tk.DISABLED)

    def set_status(self, text: str):
        """设置状态栏 (GUI + 控制台)"""
        self.status_var.set(text)
        self.root.update_idletasks()
        # 控制台显示
        print(f"  [{datetime.now().strftime('%H:%M:%S')}] {text}", flush=True)

    def set_progress(self, value: float):
        """设置进度条"""
        self.progress_var.set(value)
        self.root.update_idletasks()

    # ========== 初始化检查 ==========

    def _initial_check(self):
        """启动检查"""
        self.log("GitHub Booster v2.0 启动")
        self.log(f"管理员权限: {'✓' if self.is_admin else '✗ (建议以管理员身份运行)'}")
        if not self.is_admin:
            self.log("提示: Hosts 写入和 DNS 设置需要管理员权限", "WARNING")

        # 更新状态卡片
        self._update_status_card("DNS 状态", "就绪", "orange")
        self._update_status_card("Hosts 状态", "就绪", "orange")
        self._update_status_card("代理状态", "就绪", "orange")
        self._update_status_card("连通性", "未测试", "gray")

    def _update_status_card(self, title: str, value: str, color: str = "black"):
        """更新状态卡片"""
        card = getattr(self, f"card_{title}", None)
        if card:
            card.config(text=value, foreground=color)

    # ========== 核心功能 ==========

    def _one_click_optimize(self):
        """一键优化 - 执行所有优化步骤"""
        self.log("========================================")
        self.log("开始一键优化...")
        self.set_status("正在一键优化...")

        async def _async_detect():
            return await quick_detect("github.com")

        async def _async_batch():
            resolver = DnsResolver()
            try:
                results = await resolver.batch_resolve(GITHUB_DOMAINS[:10])
                ip_mapping = {}
                for domain, ips in results.items():
                    if ips:
                        ip = ips[0][0]
                        if ip not in ip_mapping:
                            ip_mapping[ip] = []
                        ip_mapping[ip].append(domain)
                return ip_mapping
            finally:
                await resolver.close()

        def step1(result):
            self.log("✓ DNS 污染检测完成")
            self.set_progress(25)
            # 直接进入批量解析获取 IP
            self.executor.run(_async_batch(), step2)

        def step2(ip_mapping):
            self.log("✓ 最佳 IP 获取完成")
            self.set_progress(50)
            # 传递到下一步写入 Hosts
            step3(ip_mapping)

        def step3(ip_mapping):
            if ip_mapping:
                self.log(f"✓ 获取到 {len(ip_mapping)} 个 IP 映射")
                # 写入 hosts
                result = self.hosts_manager.update_hosts_with_best_ips(ip_mapping)
                if result["success"]:
                    self.log(f"✓ Hosts 已更新: {result['entries_added']} 条记录")
                else:
                    self.log(f"✗ Hosts 更新失败: {result['error']}", "ERROR")
            else:
                self.log("✗ 获取 IP 失败", "ERROR")
            self.set_progress(75)

            # 刷新 DNS
            self._flush_dns()

            self.set_progress(100)
            self.set_status("一键优化完成!")
            self.log("✓ 一键优化完成!")
            self.log("========================================")
            self._update_status_card("连通性", "已优化", "green")

        self.executor.run(_async_detect(), step1)

    def _quick_diagnose(self):
        """快速诊断"""
        self.log("========================================")
        self.log("开始快速诊断...")
        self.set_status("诊断中...")

        async def diagnose():
            result = {
                "dns_pollution": False,
                "github_reachable": False,
                "best_ping": None,
                "dns_servers_ok": 0,
                "total_dns_servers": 0,
            }

            # 检测污染
            try:
                pollution = await quick_detect("github.com")
                result["dns_pollution"] = pollution.get("is_polluted", False)
                result["recommended"] = pollution.get("recommended_ips", [])
            except Exception as e:
                self.log(f"污染检测失败: {e}", "ERROR")

            # 测试连通性
            try:
                resolver = DnsResolver()
                conn = await resolver.test_connectivity("github.com")
                await resolver.close()
                result["github_reachable"] = conn.get("overall", False)
                result["best_ping"] = conn.get("tcp_ping")
                result["dns_pollution"] = conn.get("dns_pollution", result["dns_pollution"])
            except Exception as e:
                self.log(f"连通性测试失败: {e}", "ERROR")

            return result

        def show_result(result):
            self.set_status("诊断完成")

            # 更新状态卡片
            if result.get("dns_pollution"):
                self._update_status_card("DNS 状态", "⚠ 被污染", "red")
                self.log("⚠ DNS 污染: 检测到 DNS 污染!", "WARNING")
            else:
                self._update_status_card("DNS 状态", "✓ 正常", "green")
                self.log("✓ DNS 状态: 正常")

            if result.get("github_reachable"):
                self._update_status_card("连通性", "✓ 可达", "green")
            else:
                self._update_status_card("连通性", "✗ 不可达", "red")

            ping = result.get("best_ping")
            if ping:
                self._update_status_card("连通性", f"{ping:.0f}ms", "green" if ping < 500 else "orange")

            # 显示推荐 IP
            rec = result.get("recommended", [])
            self._append_dashboard("\n--- 诊断结果 ---\n")
            self._append_dashboard(f"DNS 污染: {'是' if result.get('dns_pollution') else '否'}\n")
            self._append_dashboard(f"GitHub 连通: {'是' if result.get('github_reachable') else '否'}\n")
            if ping:
                self._append_dashboard(f"最佳延迟: {ping:.0f}ms\n")
            if rec:
                self._append_dashboard(f"推荐 IP: {rec[:3]}\n")

            self.log("诊断完成")
            self.log("========================================")

        self.executor.run(diagnose(), show_result)

    def _detect_pollution(self):
        """检测 DNS 污染"""
        domain = self.dns_domain_var.get() or "github.com"
        self.log(f"检测 DNS 污染: {domain}")
        self.set_status(f"检测 {domain}...")

        async def detect():
            resolver = DnsResolver()
            try:
                return await resolver.detect_pollution(domain)
            finally:
                await resolver.close()

        def show(result):
            self.set_status("检测完成")

            if result.get("is_polluted"):
                self._update_status_card("DNS 状态", "⚠ 被污染", "red")
                self.dns_result_text.insert(tk.END, f"\n⚠ {domain}: 检测到 DNS 污染!\n")
            else:
                self._update_status_card("DNS 状态", "✓ 正常", "green")
                self.dns_result_text.insert(tk.END, f"\n✓ {domain}: DNS 正常\n")

            self.dns_result_text.insert(tk.END, f"系统 DNS IP: {result.get('system_dns_ips', [])}\n")
            self.dns_result_text.insert(tk.END, f"可信 DNS IP: {result.get('trusted_dns_ips', [])}\n")
            self.dns_result_text.insert(tk.END, f"推荐 IP: {result.get('recommended_ips', [])}\n")

            rec = result.get("recommended_ips", [])
            if rec:
                self.dns_result_text.insert(tk.END, f"\n建议将以下 IP 写入 Hosts:\n")
                for ip, ping in rec[:3] if isinstance(rec[0], tuple) else [(ip, 0) for ip in rec[:3]]:
                    ping_str = f" ({ping}ms)" if ping else ""
                    self.dns_result_text.insert(tk.END, f"  {ip}{ping_str}  {domain}\n")
                # 保存推荐 IP 以便直接写入 Hosts
                ips_list = [ip for ip, _ in (rec[:3] if isinstance(rec[0], tuple) else [(ip, 0) for ip in rec[:3]])]
                self._last_recommended_mapping = {domain: ips_list}

            self.log(f"DNS 污染检测完成: {'被污染' if result.get('is_polluted') else '正常'}")

        self.executor.run(detect(), show)

    def _resolve_domain(self):
        """解析域名"""
        domain = self.dns_domain_var.get() or "github.com"
        self.log(f"解析域名: {domain}")
        self.set_status(f"解析 {domain}...")

        async def resolve():
            return await quick_resolve(domain)

        def show(results):
            self.set_status("解析完成")
            self.dns_result_text.delete(1.0, tk.END)
            self.dns_result_text.insert(tk.END, f"域名: {domain}\n")
            self.dns_result_text.insert(tk.END, "=" * 50 + "\n\n")

            if results:
                self.dns_result_text.insert(tk.END, f"\n推荐写入 Hosts:\n")
                ips_for_hosts = []
                for ip, count, avg, score in results:
                    self.dns_result_text.insert(
                        tk.END,
                        f"  {ip:<16}  延迟:{avg:.0f}ms  评分:{score:.1f}  来源数:{count}\n")
                    ips_for_hosts.append(ip)
                # 保存推荐 IP 映射
                self._last_recommended_mapping = {domain: ips_for_hosts[:3]}
                self.dns_result_text.insert(tk.END,
                    f"\n💡 点击「✏️ 写入 Hosts」按钮可将这些 IP 写入系统 Hosts 文件\n")
            else:
                self.dns_result_text.insert(tk.END, "未找到有效 IP\n")

            count = len(results) if results else 0
            self.log(f"域名解析完成: 找到 {count} 个 IP")

        self.executor.run(resolve(), show)

    def _write_recommended_to_hosts(self):
        """将推荐的 IP 直接写入 Hosts 文件"""
        if not self._last_recommended_mapping:
            # 如果还没有检测结果, 先做一次检测
            self.log("没有已保存的推荐 IP, 正在快速检测...")
            self._detect_pollution()
            # 检测完成后自动写入 (通过 callback 触发)
            self.root.after(3000, self._write_recommended_to_hosts)
            return

        # 构建 hosts 映射
        ip_mapping = {}
        for domain, ips in self._last_recommended_mapping.items():
            for ip in ips:
                if ip not in ip_mapping:
                    ip_mapping[ip] = []
                if domain not in ip_mapping[ip]:
                    ip_mapping[ip].append(domain)

        if not ip_mapping:
            self.log("没有可写入的 IP 映射", "WARNING")
            return

        from .hosts_manager import HostsManager
        mgr = HostsManager()

        if not mgr.is_admin():
            self.log("⚠ 需要管理员权限才能写入 Hosts 文件!", "WARNING")
            self.log("请右键点击程序 → 以管理员身份运行", "WARNING")
            return

        # 确认对话框
        domain_count = sum(len(domains) for domains in ip_mapping.values())
        if not messagebox.askyesno(
            "写入 Hosts 文件",
            f"将把 {len(ip_mapping)} 个 IP 对应 {domain_count} 个域名写入系统 Hosts 文件。\n\n"
            + "\n".join(f"  {ip} → {', '.join(ds[:3])}..." for ip, ds in list(ip_mapping.items())[:5])
            + ("\n  ..." if len(ip_mapping) > 5 else "") + "\n\n"
            + "继续吗?"
        ):
            return

        self.log("正在写入 Hosts 文件...")

        async def _do_write():
            return await mgr.update_hosts_with_best_ips(ip_mapping, backup_before=True)

        def _on_write_done(result):
            if result and result.get("success"):
                self.log(f"✓ Hosts 写入成功! {result['entries_added']} 个条目, {result['domains_covered']} 个域名")
                self._update_status_card("Hosts 状态", f"已更新 ({result['domains_covered']}域)", "green")
                self._view_hosts()
                self._flush_dns()
            else:
                err = result.get("error", "未知错误") if result else "异步任务失败"
                self.log(f"✗ Hosts 写入失败: {err}", "ERROR")
            self._last_recommended_mapping = {}

        self.executor.run(_do_write(), _on_write_done)

    def _batch_resolve(self):
        """批量解析所有域名"""
        self.log("开始批量解析所有 GitHub 域名...")
        self.set_status("批量解析中...")

        async def batch():
            resolver = DnsResolver()
            try:
                results = {}
                total = len(GITHUB_DOMAINS)

                for i, domain in enumerate(GITHUB_DOMAINS):
                    ips = await resolver.get_best_ips(domain)
                    results[domain] = ips
                    progress = (i + 1) / total * 100
                    self.root.after(0, self.set_progress, progress)
                    self.root.after(0, self.set_status, f"解析 {i+1}/{total}: {domain}")

                return results
            finally:
                await resolver.close()

        def show(results):
            self.set_progress(100)
            self.set_status("批量解析完成")

            self.dns_result_text.delete(1.0, tk.END)
            self.dns_result_text.insert(tk.END, "批量解析结果\n")
            self.dns_result_text.insert(tk.END, "=" * 60 + "\n\n")

            success_count = 0
            for domain, ips in results.items():
                if ips:
                    success_count += 1
                    ip_str = ", ".join(f"{ip}({score:.0f})" for ip, _, _, score in ips[:2])
                    self.dns_result_text.insert(tk.END, f"{domain:<45} -> {ip_str}\n")

            total = len(results) if results else 0
            self.dns_result_text.insert(tk.END, f"\n总计: {total} 个域名, {success_count} 个解析成功\n")

            self.log(f"批量解析完成: {success_count}/{total} 成功")

            # 询问是否写入 Hosts
            if success_count > 0:
                if messagebox.askyesno("写入 Hosts", "解析完成，是否将结果写入 Hosts 文件？"):
                    self._update_hosts_with_results(results)

        self.executor.run(batch(), show)

    def _update_hosts_with_results(self, results: Dict[str, List] = None):
        """用解析结果更新 Hosts"""
        self.log("更新 Hosts 文件...")
        self.set_status("更新 Hosts...")

        async def get_ips():
            if results:
                return results
            resolver = DnsResolver()
            try:
                return await resolver.batch_resolve(GITHUB_DOMAINS)
            finally:
                await resolver.close()

        def do_update(r):
            if not r:
                self.log("没有可用数据", "ERROR")
                return

            ip_mapping = {}
            for domain, ips in r.items():
                if ips:
                    ip = ips[0][0]
                    if ip not in ip_mapping:
                        ip_mapping[ip] = []
                    ip_mapping[ip].append(domain)

            if not ip_mapping:
                self.log("没有可用的 IP", "WARNING")
                return

            result = self.hosts_manager.update_hosts_with_best_ips(ip_mapping)
            if result["success"]:
                self.log(f"✓ Hosts 更新成功: {result['entries_added']} 条记录, {result['domains_covered']} 个域名")
                self._update_status_card("Hosts 状态", f"已更新 ({result['domains_covered']}域)", "green")
                self._view_hosts()
            else:
                self.log(f"✗ Hosts 更新失败: {result.get('error', '未知错误')}", "ERROR")
                if "管理员" in result.get("error", ""):
                    self.log("请以管理员身份重新运行程序", "ERROR")

            self.set_status("就绪")

        self.executor.run(get_ips(), do_update)

    def _update_hosts(self):
        """更新 Hosts - 一键操作"""
        self._batch_resolve()

    def _view_hosts(self):
        """查看当前 Hosts 内容"""
        try:
            lines = self.hosts_manager.read_hosts()
            self.hosts_text.delete(1.0, tk.END)
            self.hosts_text.insert(tk.END, "".join(lines))
        except PermissionError:
            self.log("权限不足，无法读取 Hosts 文件", "ERROR")
        except Exception as e:
            self.log(f"读取 Hosts 失败: {e}", "ERROR")

    def _clear_hosts(self):
        """清除 Booster 条目"""
        if not messagebox.askyesno("确认", "确定要清除所有 GitHub Booster 添加的 Hosts 条目吗？"):
            return

        self.log("清除 Booster Hosts 条目...")
        result = self.hosts_manager.clear_booster_entries()

        if result["success"]:
            self.log(f"✓ 已清除 Booster 条目")
            self._update_status_card("Hosts 状态", "已清除", "orange")
            self._view_hosts()
        else:
            self.log(f"✗ 清除失败: {result.get('error', '')}", "ERROR")

    def _backup_hosts(self):
        """备份 Hosts"""
        try:
            backup = self.hosts_manager.backup("手动备份")
            self.log(f"✓ Hosts 已备份: {backup.path}")
            messagebox.showinfo("备份成功", f"Hosts 已备份到:\n{backup.path}")
        except Exception as e:
            self.log(f"✗ 备份失败: {e}", "ERROR")

    def _restore_hosts(self):
        """恢复 Hosts"""
        backups = self.hosts_manager.list_backups()
        if not backups:
            messagebox.showinfo("无备份", "没有找到可恢复的备份")
            return

        # 显示备份列表
        backup_list = "\n".join(
            f"{i+1}. {os.path.basename(b.path)} ({datetime.fromtimestamp(b.timestamp)})"
            for i, b in enumerate(backups[:10])
        )
        if messagebox.askokcancel("恢复备份", f"选择要恢复的备份:\n{backup_list}\n\n将恢复最新备份?"):
            try:
                self.hosts_manager.restore(backups[0].path)
                self.log(f"✓ Hosts 已从备份恢复")
                self._view_hosts()
            except Exception as e:
                self.log(f"✗ 恢复失败: {e}", "ERROR")

    def _verify_hosts(self):
        """验证 Hosts 生效"""
        self.log("验证 Hosts 配置...")
        result = self.hosts_manager.verify_hosts_effect()

        working = result.get("working", [])
        not_working = result.get("not_working", [])
        errors = result.get("errors", [])

        if working:
            for item in working:
                self.log(f"✓ {item}")
        if not_working:
            for item in not_working:
                self.log(f"✗ {item}", "WARNING")
        if errors:
            for item in errors:
                self.log(f"  {item}", "WARNING")

        self.log(f"验证完成: {len(working)} 生效, {len(not_working)} 未生效")

    def _fetch_best_ips(self):
        """获取最佳 IP"""
        self._resolve_domain()

    def _scan_ips(self):
        """扫描 IP"""
        domain = self.scan_domain_var.get() or "github.com"
        self.log(f"扫描 {domain} 的最佳 IP...")
        self.set_status("扫描中...")

        async def scan():
            scanner = IPScanner()
            try:
                return await scanner.find_best_ips(domain, count=5)
            finally:
                scanner.close()

        def show(results):
            self.set_status("扫描完成")

            # 清空表格
            for item in self.scan_tree.get_children():
                self.scan_tree.delete(item)

            if results:
                for r in results:
                    self.scan_tree.insert("", tk.END, values=(
                        r.get("ip", ""),
                        f'{r.get("avg_latency", 0):.0f}',
                        "✓" if r.get("ssl_valid") else "✗",
                        f'{r.get("final_score", 0):.0f}',
                        r.get("cert_cn", "DNS")[:20]
                    ))
                self.log(f"✓ 扫描完成: 找到 {len(results)} 个可用 IP")
            else:
                self.log("✗ 未找到可用 IP", "WARNING")

        self.executor.run(scan(), show)

    def _verify_known(self):
        """验证已知 IP"""
        domain = self.scan_domain_var.get() or "github.com"
        self.log(f"验证已知 IP ({domain})...")
        self.set_status("验证中...")

        async def verify():
            scanner = IPScanner()
            try:
                return await scanner.verify_known_ips(domain)
            finally:
                scanner.close()

        def show(results):
            self.set_status("验证完成")

            for item in self.scan_tree.get_children():
                self.scan_tree.delete(item)

            if results:
                for r in results:
                    self.scan_tree.insert("", tk.END, values=(
                        r.get("ip", ""),
                        f'{r.get("latency", 0):.0f}',
                        "✓" if r.get("ssl_valid") else "✗",
                        f'{r.get("quality_score", 0):.0f}',
                        r.get("cert_cn", "")[:20]
                    ))
                self.log(f"✓ 验证完成: {len(results)} 个 IP 存活")
            else:
                self.log("✗ 没有 IP 存活", "WARNING")

        self.executor.run(verify(), show)

    def _test_connectivity(self):
        """测试连通性"""
        self.log("测试 GitHub 连通性...")
        self.set_status("测试中...")

        self.executor.run(self._async_connectivity_test(), self._show_connectivity)

    async def _async_connectivity_test(self):
        resolver = DnsResolver()
        try:
            return await resolver.test_connectivity("github.com")
        finally:
            await resolver.close()

    def _show_connectivity(self, result):
        self.set_status("测试完成")

        if not result:
            self.log("连通性测试失败", "ERROR")
            return

        self.dns_result_text.delete(1.0, tk.END)
        self.dns_result_text.insert(tk.END, "GitHub 连通性测试\n")
        self.dns_result_text.insert(tk.END, "=" * 40 + "\n\n")

        overall = result.get("overall", False)
        self.dns_result_text.insert(tk.END, f"总体状态: {'✓ 可达' if overall else '✗ 不可达'}\n\n")

        pollution = result.get("dns_pollution", False)
        self.dns_result_text.insert(tk.END, f"DNS 污染: {'⚠ 是' if pollution else '✓ 否'}\n")

        ping = result.get("tcp_ping")
        if ping:
            self.dns_result_text.insert(tk.END, f"TCP Ping: {ping:.0f}ms\n")

        http = result.get("http_get", {})
        if http:
            self.dns_result_text.insert(tk.END, f"HTTP 状态: {http.get('status', 'N/A')}\n")
            if "time_ms" in http:
                self.dns_result_text.insert(tk.END, f"HTTP 响应: {http['time_ms']:.0f}ms\n")

        self.dns_result_text.insert(tk.END, "\nDNS 来源:\n")
        sys_dns = result.get("system_dns", [])
        if sys_dns:
            self.dns_result_text.insert(tk.END, f"  系统 DNS: {', '.join(f'{ip}({t:.0f}ms)' for ip, t in sys_dns)}\n")
        doh = result.get("doh", [])
        if doh:
            self.dns_result_text.insert(tk.END, f"  DoH DNS: {', '.join(f'{ip}({t:.0f}ms)' for ip, t in doh)}\n")

        # 更新状态卡片
        if overall:
            self._update_status_card("连通性", f"{ping:.0f}ms" if ping else "✓", "green")
        else:
            self._update_status_card("连通性", "✗", "red")

        self.log(f"连通性测试完成: {'可达' if overall else '不可达'}")

    def _flush_dns(self):
        """刷新 DNS 缓存"""
        self.log("正在刷新 DNS 缓存...")
        try:
            import subprocess
            result = subprocess.run(["ipconfig", "/flushdns"],
                                    capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                self.log("✓ DNS 缓存已刷新")
            else:
                self.log(f"✗ 刷新失败: {result.stderr}", "WARNING")
        except Exception as e:
            self.log(f"✗ 刷新失败: {e}", "ERROR")

    # ========== 安全防护方法 ==========

    def _full_security_check(self):
        """全面安全检查"""
        self.log("========================================")
        self.log("开始全面网络安全检查...")
        self.set_status("安全检测中...")
        self.set_progress(0)

        async def check():
            result = await self.security_engine.full_security_check("github.com")
            return result

        def show_result(result):
            self.set_progress(100)
            self.set_status("安全检测完成")

            # 更新评分
            score = result.get("overall_score", 0)
            status = result.get("overall_status", "未知")
            color = "green" if score >= 80 else ("orange" if score >= 50 else "red")
            self.security_score_label.config(text=f"{score}/100 ({status})", foreground=color)

            # 清空表格
            for item in self.security_tree.get_children():
                self.security_tree.delete(item)

            # 填充检测结果
            checks = result.get("checks", {})
            ai = result.get("ai_analysis", {})

            for check_name, check_data in checks.items():
                status_text = check_data.get("status", "未知")
                detail = str(check_data.get("detail", ""))
                if not detail:
                    detail = str(check_data.get("events", [""])[0] if check_data.get("events") else "")
                if not detail:
                    detail = str(check_data.get("error", ""))

                # 获取 AI 分析建议
                ai_info = ai.get(check_name, {})
                action = ai_info.get("action", check_data.get("countermeasure", ""))
                if not action and status_text == "安全":
                    action = "无操作"

                self.security_tree.insert("", tk.END, values=(
                    check_name,
                    f"{'⚠ ' if '危险' in status_text or '被' in status_text else '✓ '}{status_text}",
                    detail[:80] if detail else "-",
                    action[:60] if action else "-"
                ))

            # 高亮关键发现
            for finding in result.get("critical_findings", []):
                self.log(f"⚠ {finding}", "WARNING")

            self.log(f"安全评分: {score}/100 ({status})")

            # 关键发现告警
            if score < 50:
                self.log("⚠ 安全评分过低，建议立即采取措施!", "CRITICAL")
                messagebox.showwarning(
                    "安全警告",
                    f"安全评分: {score}/100 - {status}\n\n"
                    f"发现 {len(result.get('critical_findings', []))} 个严重问题!\n\n"
                    "建议:\n"
                    "1. 使用 DoH/DoT 加密 DNS\n"
                    "2. 更新 hosts 文件\n"
                    "3. 检查网络环境\n"
                    "4. 使用一键优化"
                )
            elif score < 80:
                self.log(f"⚠ 安全评分中等 ({score})，建议优化", "WARNING")
            else:
                self.log("✓ 安全检查通过，网络环境安全")

            self.log("安全检查完成")
            self.log("========================================")

        self.executor.run(check(), show_result)

    def _check_ssl(self):
        """SSL 证书验证"""
        self.log("验证 GitHub SSL 证书...")
        self.set_status("SSL 验证中...")

        async def verify():
            return await asyncio.get_event_loop().run_in_executor(
                None, self.security_engine.ssl_guard.verify_certificate_pinning,
                "github.com", 443
            )

        def show(event):
            self.set_status("SSL 验证完成")

            if event.severity == "critical":
                self.log(f"⚠ SSL 中间人攻击检测!", "CRITICAL")
                self.log(f"  详情: {event.description}")
                messagebox.showerror("SSL 安全警告",
                                     f"检测到 SSL 中间人攻击!\n\n{event.description}")
            elif event.severity == "high":
                self.log(f"⚠ SSL 证书异常: {event.description}", "WARNING")
            else:
                details = event.details or {}
                self.log(f"✓ SSL 证书验证通过")
                self.log(f"  TLS 版本: {details.get('tls_version', '未知')}")
                self.log(f"  密码套件: {details.get('cipher', '未知')}")
                self.log(f"  指纹: {details.get('fingerprint', '未知')[:30]}...")

        self.executor.run(verify(), show)

    def _check_arp(self):
        """ARP 欺骗检测"""
        self.log("检测 ARP 欺骗...")
        self.set_status("ARP 检测中...")

        def do_check():
            events = self.security_engine.arp_guard.check_arp_spoof()
            return events

        def show(events):
            self.set_status("ARP 检测完成")

            if events:
                for e in events:
                    sev = "CRITICAL" if e.severity == "critical" else "WARNING"
                    self.log(f"⚠ [{sev}] {e.description}", sev)
                    if e.countermeasure:
                        self.log(f"  建议: {e.countermeasure}")
                messagebox.showwarning(
                    "ARP 安全警告",
                    f"检测到 {len(events)} 个 ARP 安全事件!\n\n"
                    f"最高严重级别: {max(e.severity for e in events)}\n\n"
                    "建议检查局域网环境，可能存在 ARP 欺骗攻击。"
                )
            else:
                self.log("✓ ARP 表正常，未检测到欺骗攻击")

        threading.Thread(target=lambda: self.root.after(0, show, do_check()), daemon=True).start()

    def _start_security_monitor(self):
        """启动安全实时监控"""
        self.log("启动安全实时监控...")

        def on_event(event):
            self.log(f"⚠ [{event.severity.upper()}] {event.description}", event.severity.upper())

        self.security_engine.start_arp_monitoring(on_event)
        self.log("✓ ARP 实时监控已启动 (每5秒检查一次)")

    # ========== 交互式弹窗系统 ==========

    def _on_security_alert(self, event: SecurityEvent):
        """
        安全告警弹窗回调
        当检测到攻击时由 security_interactive 调用
        返回 UserDecision 对象
        """
        # 在 GUI 线程中显示弹窗
        decision = [None]

        def show_dialog():
            dialog = tk.Toplevel(self.root)
            dialog.title(f"⚠ 安全告警 - {event.event_type}")
            dialog.geometry("550x420")
            dialog.transient(self.root)
            dialog.grab_set()

            # 告警信息
            main_frame = ttk.Frame(dialog, padding=15)
            main_frame.pack(fill=tk.BOTH, expand=True)

            # 严重级别
            severity_colors = {"critical": "red", "high": "orange",
                               "medium": "gold", "low": "green", "info": "blue"}
            color = severity_colors.get(event.severity, "black")

            ttk.Label(main_frame, text=f"检测到安全事件!",
                      font=("", 14, "bold"), foreground=color).pack(anchor=tk.W)

            info_frame = ttk.LabelFrame(main_frame, text="事件详情", padding=10)
            info_frame.pack(fill=tk.BOTH, expand=True, pady=10)

            details = [
                ("事件类型", event.event_type),
                ("严重级别", event.severity.upper()),
                ("来源 IP", event.source_ip or "N/A"),
                ("目标 IP", event.target_ip or "N/A"),
                ("描述", event.description),
                ("建议措施", event.countermeasure or "无"),
            ]
            for label, value in details:
                row = ttk.Frame(info_frame)
                row.pack(fill=tk.X, pady=2)
                ttk.Label(row, text=f"{label}:", width=12,
                          anchor=tk.W, font=("", 9, "bold")).pack(side=tk.LEFT)
                ttk.Label(row, text=value, wraplength=380,
                          anchor=tk.W).pack(side=tk.LEFT, fill=tk.X, expand=True)

            # 操作选择
            action_frame = ttk.LabelFrame(main_frame, text="选择操作", padding=10)
            action_frame.pack(fill=tk.X, pady=5)

            action_var = tk.StringVar(value="block")
            actions = [
                ("🛡️ 阻止连接", "block"),
                ("👁️ 仅监控", "ignore"),
                ("🧪 送入沙盒分析", "sandbox"),
                ("✅ 允许 (不推荐)", "allow"),
            ]
            for text, val in actions:
                ttk.Radiobutton(action_frame, text=text, variable=action_var,
                                value=val).pack(anchor=tk.W)

            # 记住选择
            remember_frame = ttk.Frame(main_frame)
            remember_frame.pack(fill=tk.X, pady=5)

            remember_var = tk.StringVar(value="never")
            ttk.Label(remember_frame, text="记住本次选择:",
                      font=("", 9, "bold")).pack(side=tk.LEFT)
            remembers = [
                ("不记住", "never"),
                ("记住此来源", "this_source"),
                ("记住此类攻击", "this_type"),
                ("记住全部", "all"),
            ]
            for text, val in remembers:
                ttk.Radiobutton(remember_frame, text=text,
                                variable=remember_var,
                                value=val).pack(side=tk.LEFT, padx=5)

            # 备注
            ttk.Label(main_frame, text="备注 (可选):").pack(anchor=tk.W)
            comment_entry = ttk.Entry(main_frame, width=60)
            comment_entry.pack(fill=tk.X, pady=2)

            # 按钮
            btn_frame = ttk.Frame(dialog, padding=10)
            btn_frame.pack(fill=tk.X)

            def on_confirm():
                from .security_interactive import UserDecision, RememberPolicy
                decision[0] = UserDecision(
                    event_type=event.event_type,
                    source_key=event.source_ip or event.event_type,
                    action=action_var.get(),
                    remember_policy=remember_var.get(),
                    timestamp=time.time(),
                    comment=comment_entry.get(),
                )
                dialog.destroy()

            def on_auto():
                decision[0] = None  # 自动模式
                self.interactive_security.auto_mode = True
                dialog.destroy()

            ttk.Button(btn_frame, text="确认", command=on_confirm).pack(side=tk.RIGHT, padx=5)
            ttk.Button(btn_frame, text="进入自动模式", command=on_auto).pack(side=tk.RIGHT, padx=5)

            dialog.protocol("WM_DELETE_WINDOW", on_confirm)
            dialog.wait_window()

        # 判断是否在 GUI 主线程
        try:
            is_main_thread = threading.current_thread() == threading.main_thread()
        except Exception:
            is_main_thread = True

        if is_main_thread:
            # 主线程中直接显示弹窗 (阻塞式)
            show_dialog()
        else:
            # 后台线程: 通过 after 调度到 GUI 线程
            self.root.after(0, show_dialog)
            # 等待用户决策 (带超时防止永久阻塞)
            timeout = 300  # 5 分钟超时
            while decision[0] is None and not self.interactive_security.auto_mode and timeout > 0:
                time.sleep(0.1)
                timeout -= 1

        from .security_interactive import UserDecision
        return decision[0] if not self.interactive_security.auto_mode else None

    # ========== 规则库管理 ==========

    def _refresh_rules(self):
        """刷新规则列表"""
        for item in self.rules_tree.get_children():
            self.rules_tree.delete(item)
        for r in self.interactive_security.rules.to_dict_list():
            self.rules_tree.insert("", tk.END, values=(
                r["name"], r["type"], r["source"], r["action"],
                r["priority"], r["enabled"], r["hits"], r["desc"]
            ))
        self.log(f"规则库已刷新: {len(self.rules_tree.get_children())} 条规则")

    def _add_rule_dialog(self):
        """添加规则弹窗"""
        dialog = tk.Toplevel(self.root)
        dialog.title("添加安全规则")
        dialog.geometry("450x350")
        dialog.transient(self.root)
        dialog.grab_set()

        frame = ttk.Frame(dialog, padding=15)
        frame.pack(fill=tk.BOTH, expand=True)

        fields = {}
        entries = [
            ("规则名称", "name"),
            ("事件类型 (*=全部)", "event_type"),
            ("来源模式 (IP/CIDR/*)", "source_pattern"),
            ("动作 (allow/block/sandbox/ignore)", "action"),
            ("优先级 (0-100)", "priority"),
            ("描述", "description"),
        ]
        for i, (label, key) in enumerate(entries):
            ttk.Label(frame, text=label).grid(row=i, column=0, sticky=tk.W, pady=3)
            entry = ttk.Entry(frame, width=40)
            entry.grid(row=i, column=1, padx=5, pady=3)
            if key == "action":
                entry.insert(0, "block")
            elif key == "priority":
                entry.insert(0, "50")
            elif key == "event_type":
                entry.insert(0, "*")
            elif key == "source_pattern":
                entry.insert(0, "*")
            fields[key] = entry

        def on_save():
            rule = SecurityRule(
                rule_id=f"user_{int(time.time())}",
                name=fields["name"].get() or "未命名规则",
                event_type=fields["event_type"].get() or "*",
                source_pattern=fields["source_pattern"].get() or "*",
                action=fields["action"].get() or "block",
                priority=int(fields["priority"].get() or 50),
                description=fields["description"].get() or "",
                created=time.time(),
                updated=time.time(),
            )
            self.interactive_security.rules.add_rule(rule)
            self._refresh_rules()
            self.log(f"✓ 规则已添加: {rule.name}")
            dialog.destroy()

        ttk.Button(frame, text="保存", command=on_save).grid(row=len(entries), column=1, pady=10)

    def _edit_rule(self):
        """编辑选中的规则"""
        sel = self.rules_tree.selection()
        if not sel:
            messagebox.showinfo("提示", "请先选择一条规则")
            return

        values = self.rules_tree.item(sel[0])["values"]
        rule_id = values[0]  # We store rule_id in a hidden way

        # Find the rule
        for r in self.interactive_security.rules.get_all_rules():
            if r.name == values[0]:
                self._add_rule_dialog()  # Simplified - just show add dialog
                return
        self._add_rule_dialog()

    def _delete_rule(self):
        """删除选中的规则"""
        sel = self.rules_tree.selection()
        if not sel:
            messagebox.showinfo("提示", "请先选择一条规则")
            return
        values = self.rules_tree.item(sel[0])["values"]
        name = values[0]

        if messagebox.askyesno("确认删除", f"确定要删除规则「{name}」吗?"):
            # Find and delete by name
            for r in self.interactive_security.rules.get_all_rules():
                if r.name == name:
                    self.interactive_security.rules.delete_rule(r.rule_id)
                    break
            self._refresh_rules()
            self.log(f"✓ 规则已删除: {name}")

    def _toggle_rule(self):
        """切换规则启用状态"""
        sel = self.rules_tree.selection()
        if not sel:
            return
        values = self.rules_tree.item(sel[0])["values"]
        name = values[0]
        for r in self.interactive_security.rules.get_all_rules():
            if r.name == name:
                enabled = self.interactive_security.rules.toggle_rule(r.rule_id)
                self._refresh_rules()
                self.log(f"规则「{name}」已{'启用' if enabled else '禁用'}")
                break

    # ========== 攻击日志 ==========

    def _refresh_attack_log(self):
        """刷新攻击日志"""
        for item in self.attack_tree.get_children():
            self.attack_tree.delete(item)
        records = self.interactive_security.logger.get_recent(200)
        for r in reversed(records):
            t = datetime.fromtimestamp(r.timestamp).strftime("%Y-%m-%d %H:%M:%S")
            self.attack_tree.insert("", tk.END, values=(
                t, r.event_type, r.severity.upper(),
                r.source_ip or "-", r.action_taken,
                r.description[:80]
            ), tags=(r.record_id,))
        self.log(f"攻击日志已刷新: {len(records)} 条记录")

    def _show_attack_stats(self):
        """显示攻击统计"""
        stats = self.interactive_security.logger.get_statistics()
        msg = (
            f"攻击统计\n{'='*30}\n\n"
            f"总攻击次数: {stats['total']}\n"
            f"最近24小时: {stats['recent_24h']}\n\n"
            f"按类型:\n"
        )
        for etype, count in sorted(stats.get("by_type", {}).items(),
                                    key=lambda x: -x[1])[:10]:
            msg += f"  {etype}: {count}次\n"

        msg += f"\nTop 攻击者:\n"
        for atk in stats.get("top_attackers", [])[:10]:
            msg += f"  {atk['ip']}: {atk['count']}次\n"

        messagebox.showinfo("攻击统计", msg)

    def _search_attack_log(self):
        """搜索攻击日志"""
        ip = self.attack_search_var.get().strip()
        if not ip:
            self._refresh_attack_log()
            return
        for item in self.attack_tree.get_children():
            self.attack_tree.delete(item)
        records = self.interactive_security.logger.get_by_ip(ip)
        for r in reversed(records):
            t = datetime.fromtimestamp(r.timestamp).strftime("%Y-%m-%d %H:%M:%S")
            self.attack_tree.insert("", tk.END, values=(
                t, r.event_type, r.severity.upper(),
                r.source_ip or "-", r.action_taken, r.description[:80]
            ))
        self.log(f"搜索 IP {ip}: 找到 {len(records)} 条记录")

    def _resolve_attack(self):
        """标记攻击为已解决"""
        sel = self.attack_tree.selection()
        if not sel:
            return
        record_id = self.attack_tree.item(sel[0])["tags"][0]
        self.interactive_security.logger.resolve(record_id, "用户标记已解决")
        self.log(f"✓ 攻击记录已标记为已解决")
        self._refresh_attack_log()

    # ========== 沙盒管理 ==========

    def _set_sandbox_mode(self):
        """设置沙盒工作模式"""
        mode = self.sandbox_mode_var.get()
        from .security_interactive import SandboxMode
        mode_map = {
            "disabled": SandboxMode.DISABLED,
            "monitor": SandboxMode.MONITOR,
            "isolate": SandboxMode.ISOLATE,
            "analyze": SandboxMode.ANALYZE,
        }
        self.interactive_security.sandbox.mode = mode_map.get(mode, SandboxMode.MONITOR)
        self.log(f"沙盒模式已设为: {mode}")
        self._refresh_sandbox()

    def _refresh_sandbox(self):
        """刷新沙盒状态"""
        summary = self.interactive_security.sandbox.get_sandbox_summary()
        self.sandbox_info_label.config(
            text=f"模式: {summary['mode']} | 活跃隔离: {summary['active_isolutions']} | "
                 f"总计: {summary['total_isolutions']} | 防火墙规则: {summary['fw_rules']}"
        )

        for item in self.sandbox_tree.get_children():
            self.sandbox_tree.delete(item)
        for entry in self.interactive_security.sandbox.get_active_isolations():
            self.sandbox_tree.insert("", tk.END, values=(
                entry["ip"], entry["mode"], entry["elapsed"],
                entry["remaining"], entry["blocked"], entry["notes"]
            ))

    def _unisolate_ip(self):
        """解除选中 IP 的隔离"""
        sel = self.sandbox_tree.selection()
        if not sel:
            return
        ip = self.sandbox_tree.item(sel[0])["values"][0]
        if messagebox.askyesno("确认", f"确定要解除对 {ip} 的隔离吗?"):
            result = self.interactive_security.sandbox.unisolate_ip(ip)
            self.log(result["message"])
            self._refresh_sandbox()

    def _manual_isolate(self):
        """手动隔离一个 IP"""
        ip = simpledialog.askstring("手动隔离", "输入要隔离的 IP 地址:")
        if ip:
            result = self.interactive_security.sandbox.isolate_ip(ip, duration=3600)
            self.log(result["message"])
            self._refresh_sandbox()

    def _clean_sandbox(self):
        """清理过期隔离"""
        count = self.interactive_security.sandbox.clean_expired()
        self.log(f"已清理 {count} 个过期隔离")
        self._refresh_sandbox()

    def _set_system_dns(self):
        """设置系统 DNS"""
        primary = self.dns_primary_var.get()
        secondary = self.dns_secondary_var.get()
        self.log(f"设置系统 DNS: {primary}, {secondary}")
        self.set_status("设置 DNS...")

        result = self.dns_manager.set_dns(primary, secondary)
        if result["success"]:
            self.log(f"✓ {result['message']}")
        else:
            self.log(f"✗ {result['message']}", "ERROR")

        self.set_status("就绪")

    def _reset_dns(self):
        """恢复 DNS 为自动"""
        self.log("恢复 DNS 为自动获取...")
        result = self.dns_manager.reset_dns_to_auto()
        self.log(result["message"])

    def _set_proxy(self):
        """设置系统代理"""
        server = self.proxy_server_var.get()
        try:
            port = int(self.proxy_port_var.get())
        except ValueError:
            messagebox.showerror("错误", "端口号必须是数字")
            return

        self.log(f"设置系统代理: {server}:{port}")
        result = self.proxy_manager.set_system_proxy(server, port)
        self.log(result["message"])

    def _disable_proxy(self):
        """取消系统代理"""
        self.log("取消系统代理...")
        result = self.proxy_manager.disable_system_proxy()
        self.log(result["message"])

    def _ping_test(self):
        """Ping 测试"""
        self.log("Ping GitHub...")
        self.set_status("Pinging...")

        def do_ping():
            return self.diag.ping("github.com", count=4)

        def show(result):
            self.set_status("完成")
            if result["success"]:
                self.log(f"Ping: 最小={result['min_ms']}ms 最大={result['max_ms']}ms 平均={result['avg_ms']}ms")
            else:
                self.log(f"Ping 失败: {result.get('output', '')[:100]}", "WARNING")

        # 在线程中运行
        import threading
        threading.Thread(target=lambda: self.root.after(0, show, do_ping()), daemon=True).start()

    def _port_test(self):
        """端口测试"""
        self.log("检测 GitHub 端口状态...")
        result = self.diag.check_firewall("github.com")
        for port, status in result.items():
            self.log(f"  端口 {port}: {status}")

    def _sni_test(self):
        """SNI 阻断检测"""
        self.log("检测 SNI 阻断...")
        self.set_status("检测 SNI...")

        def do_sni():
            return self.sni.check_sni_block("github.com")

        def show(result):
            self.set_status("完成")
            if result.get("is_blocked"):
                self.log("⚠ 检测到 SNI 阻断!", "WARNING")
                self.log("建议使用代理或 SNI 绕过方案")
            else:
                self.log("✓ SNI 正常，无阻断")

        threading.Thread(target=lambda: self.root.after(0, show, do_sni()), daemon=True).start()

    def _traceroute(self):
        """路由追踪"""
        self.log("路由追踪 github.com...")
        self.set_status("路由追踪中...")

        threading.Thread(target=self._do_traceroute, daemon=True).start()

    def _do_traceroute(self):
        hops = self.diag.traceroute("github.com", max_hops=15)
        self.root.after(0, lambda: self._show_traceroute(hops))

    def _show_traceroute(self, hops):
        self.set_status("完成")
        self.log("路由追踪结果:")
        for hop in hops:
            ip = hop.get("ip", "*")
            latency = hop.get("latency", "*")
            self.log(f"  {hop.get('hop', '?'):>2}. {ip:<20} {latency}")

    def _export_report(self):
        """导出诊断报告"""
        filename = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")],
            title="导出诊断报告"
        )
        if not filename:
            return

        report = [
            "=" * 60,
            "GitHub Booster v2.0 - 诊断报告",
            f"生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"管理员权限: {'是' if self.is_admin else '否'}",
            "=" * 60,
            "",
            "--- 系统信息 ---",
            f"系统: {sys.platform}",
            f"Python: {sys.version}",
            "",
            "--- Hosts 状态 ---",
        ]

        try:
            hosts_status = check_hosts_status()
            report.append(f"Booster 激活: {hosts_status.get('is_booster_active', '未知')}")
            report.append(f"备份数: {hosts_status.get('backup_count', 0)}")
        except Exception as e:
            report.append(f"获取失败: {e}")

        report.append("")
        report.append("--- 当前 Hosts (GitHub 相关) ---")
        try:
            lines = self.hosts_manager.read_hosts()
            for line in lines:
                if any(d in line for d in ["github", "GitHub"]):
                    report.append(line.rstrip())
        except Exception:
            report.append("读取失败")

        try:
            with open(filename, 'w', encoding='utf-8') as f:
                f.write('\n'.join(report))
            self.log(f"✓ 报告已导出: {filename}")
        except Exception as e:
            self.log(f"✗ 导出失败: {e}", "ERROR")

    def _clear_log(self):
        """清空日志"""
        self.log_text.config(state=tk.NORMAL)
        self.log_text.delete(1.0, tk.END)
        self.log_text.config(state=tk.DISABLED)

    def _show_about(self):
        """关于对话框"""
        messagebox.showinfo(
            "关于 GitHub Booster",
            "GitHub Booster v2.0\n\n"
            "全方位 DNS 防污染工具\n\n"
            "核心算法融合多个开源项目:\n"
            "  • GitHub520 - 多源 DoH + TCP ping\n"
            "  • ineo6/hosts - LRU缓存 + Provider机制\n"
            "  • cnNetTool - DNS测速 + SSL验证\n"
            "  • GitHub-IP-hosts - CI自动化\n"
            "  • TinsFox/github-hosts - Cloudflare Workers\n\n"
            "独创增强:\n"
            "  • 7层DNS解析引擎\n"
            "  • 智能共识选举算法\n"
            "  • IP历史表现追踪\n"
            "  • DNS指纹污染检测\n"
            "  • 自适应服务器选择"
        )

    def _show_help(self):
        """帮助对话框"""
        messagebox.showinfo(
            "使用说明",
            "GitHub Booster 使用步骤:\n\n"
            "1. 以管理员身份运行 (推荐)\n"
            "2. 点击「快速诊断」检测当前网络状况\n"
            "3. 点击「一键优化」自动完成所有优化\n"
            "4. 如需手动操作，可使用各选项卡的独立功能\n\n"
            "功能说明:\n"
            "  • DNS 解析: 多种 DNS 查询方式\n"
            "  • Hosts 管理: 自动更新 hosts 文件\n"
            "  • IP 扫描: 寻找最快 IP 节点\n"
            "  • 系统配置: DNS/代理/诊断\n\n"
            "提示: Hosts 写入需要管理员权限"
        )

    def __del__(self):
        """清理资源"""
        try:
            # DnsResolver.close() 是异步方法, 在 __del__ 中同步调用会报警
            # 使用线程安全的方式处理
            import asyncio
            try:
                loop = asyncio.new_event_loop()
                loop.run_until_complete(self.dns_resolver.close())
                loop.close()
            except Exception:
                pass
            self.ip_scanner.close()
        except Exception:
            pass


def main():
    """启动应用"""
    root = tk.Tk()
    app = GitHubBoosterApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
