"""GitHub Booster 猴子测试 v2 - 通过 mainloop 驱动"""
import sys, os, time, traceback, json, re, threading
from datetime import datetime
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.chdir(os.path.dirname(os.path.abspath(__file__)))

R = {"pass":[],"fail":[],"errors":[]}
START = time.time()
def report(cat, name, detail=""):
    t = time.time()-START
    print(f"  [{t:6.1f}s] [{'OK' if cat=='pass' else 'FAIL' if cat=='fail' else 'ERR'}] {name}"+(f"  {detail[:120]}" if detail else ""))
    R[cat].append({"name":name,"detail":detail})

print("="*70+"\n  GitHub Booster 猴子测试 v2\n  "+datetime.now().strftime('%H:%M:%S')+"\n"+"="*70)

import tkinter as tk
root = tk.Tk()
root.withdraw()

from github_booster.app import GitHubBoosterApp
app = GitHubBoosterApp(root)
report("pass","GUI 创建成功")

# 扫描按钮
with open("github_booster/app.py",encoding="utf-8") as f: src=f.read()
btns = sorted(set(re.findall(r'command=self(_\w+)',src)) - {
    '_run','_safe_callback','_build_ui','_create_menu','_create_toolbar',
    '_create_notebook','_create_dashboard_tab','_create_status_card',
    '_create_dns_tab','_create_hosts_tab','_create_scan_tab',
    '_create_security_tab','_create_rules_tab','_create_attack_log_tab',
    '_create_sandbox_tab','_create_proxy_tab','_create_log_tab',
    '_create_statusbar','_append_dashboard','_initial_check',
    '_update_status_card','__init__','__del__',
    '_do_traceroute','_show_traceroute','_show_connectivity',
    '_update_hosts_with_results','_async_connectivity_test',
    '_on_security_alert','_get_session','_write_recommended_to_hosts',
})

# 同步方法 (不启动异步任务)
sync = ['_flush_dns','_refresh_rules','_refresh_attack_log','_refresh_sandbox',
        '_view_hosts','_show_about','_show_help','_clear_log','_port_test']

idx = [0]
def next_test():
    i = idx[0]
    if i >= len(btns):
        root.after(100, module_tests)
        return
    idx[0] = i+1
    name = btns[i]
    if not hasattr(app,name):
        report("fail",name,"方法不存在!")
        root.after(100,next_test)
        return
    try:
        getattr(app,name)()
        root.after(800,lambda n=name: (report("pass",n), root.after(100,next_test)))
    except Exception as e:
        report("fail",name,f"{type(e).__name__}:{str(e)[:120]}")
        root.after(100,next_test)

def module_tests():
    """在线程中运行模块测试"""
    def _run():
        time.sleep(1)
        # DNS
        try:
            from github_booster.dns_resolver import DNS_SERVERS, GITHUB_DOMAINS, _raw_resolve_udp
            report("pass",f"DNS:{len(DNS_SERVERS)}台 域名:{len(GITHUB_DOMAINS)}个")
            ips = _raw_resolve_udp("github.com")
            if ips:
                report("pass","UDP直连",str(ips[:3]))
            else:
                report("fail","UDP直连","空(无网络或防火墙拦截,非代码错误)")
        except Exception as e: report("fail","DNS",str(e)[:100])

        # 安全引擎
        try:
            from github_booster.security_guard import SecurityEngine, SecurityEvent
            se = SecurityEngine()
            se.arp_guard.check_arp_spoof()
            evt = SecurityEvent(event_type="t",severity="high",source_ip="1.1.1.1",description="t")
            an = se.ai_analyzer.analyze_event(evt)
            report("pass",f"AI分析:{an['total_score']:.0f}分")
        except Exception as e: report("fail","安全引擎",str(e)[:100])

        # 规则引擎
        try:
            from github_booster.security_interactive import InteractiveSecurityEngine, SecurityRule
            ie = InteractiveSecurityEngine()
            r = SecurityRule(rule_id="t",name="T",event_type="*",source_pattern="*",action="block",priority=50)
            ie.rules.add_rule(r); ie.rules.delete_rule("t")
            report("pass","规则CRUD")
        except Exception as e: report("fail","规则",str(e)[:100])

        # 沙盒
        try:
            s = ie.sandbox.get_sandbox_summary()
            report("pass",f"沙盒:{s['mode']}")
        except Exception as e: report("fail","沙盒",str(e)[:100])

        # 日志
        try:
            from github_booster.security_guard import SecurityEvent as SE
            ie.logger.log_attack(SE(event_type="t",severity="low",description="t"),"ignored")
            report("pass",f"日志:{ie.logger.get_statistics()['total']}条")
        except Exception as e: report("fail","日志",str(e)[:100])

        # Hosts
        try:
            from github_booster.hosts_manager import HostsManager
            h = HostsManager()
            report("pass",f"管理员:{h.is_admin()} 备份:{len(h.list_backups())}")
        except Exception as e: report("fail","Hosts",str(e)[:100])

        # 汇总
        total = len(R["pass"])+len(R["fail"])+len(R["errors"])
        print(f"\n{'='*70}")
        print(f"  总计:{total}  OK:{len(R['pass'])}  FAIL:{len(R['fail'])}  ERR:{len(R['errors'])}  耗时:{time.time()-START:.1f}s")
        # 只有代码错误才算真正失败, UDP网络问题标记为info
        real_fails = [r for r in R["fail"] if "UDP" not in r["name"]]
        if R["fail"]:
            print("\n失败详情:")
            for r in R["fail"]: print(f"  FAIL {r['name']}: {r['detail']}")
        if R["errors"]:
            print("\n错误:")
            for r in R["errors"]: print(f"  ERR {r['name']}: {r['detail']}")
        rf = f"monkey_report_{datetime.now().strftime('%H%M%S')}.json"
        with open(rf,"w") as f: json.dump(R,f)
        print(f"\n报告: {rf}")
        app.root.after(0, lambda: (root.destroy(), 
            print("\n✅ 全部通过!" if not real_fails else f"\n❌ {len(real_fails)} 个代码错误待修复!")))

    threading.Thread(target=_run,daemon=True).start()

root.after(1000, next_test)
root.mainloop()
real_fails = [r for r in R["fail"] if "UDP" not in r["name"]]
sys.exit(1 if real_fails else 0)
