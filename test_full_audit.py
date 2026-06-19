"""GitHub Booster - 全面功能审计"""
import sys, os, re, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
errors,warns,passed=[],[],[]
def ok(d): passed.append(d); print(f"  OK {d}")
def fail(d,e=""): errors.append(f"  FAIL {d}"+(f" - {e}" if e else "")); print(f"  FAIL {d}"+(f" - {e}" if e else ""))
def warn(d): warns.append(f"  WARN {d}"); print(f"  WARN {d}")

print("="*60+"\n  GitHub Booster - 全面功能审计\n"+"="*60)

# 1. 模块导入
print("\n[1/5] 模块导入...")
for m in ["github_booster.dns_resolver","github_booster.hosts_manager",
          "github_booster.ip_scanner","github_booster.proxy_manager",
          "github_booster.security_guard","github_booster.security_interactive",
          "github_booster.app"]:
    try: __import__(m); ok(m)
    except Exception as e: fail(m,str(e)[:80])

# 2. 按钮vs方法交叉检查
print("\n[2/5] 按钮vs方法...")
with open("github_booster/app.py", encoding="utf-8") as f: src=f.read()
btns = set(re.findall(r'command=self\._(\w+)', src))
defs = set(re.findall(r'^\s+def\s(_\w+)\s*\(', src, re.MULTILINE))
missing = btns - defs
for r in sorted(btns):
    if r in defs: ok(f"按钮 {r}")
    else: fail(f"按钮 {r} -> 方法不存在!")
print(f"  总按钮:{len(btns)} 总方法:{len(defs)}")

# 3. 模块实例化
print("\n[3/5] 实例化...")
try:
    from github_booster.dns_resolver import DNS_SERVERS, GITHUB_DOMAINS
    ok(f"DnsResolver: {len(DNS_SERVERS)} DNS, {len(GITHUB_DOMAINS)} 域名")
except Exception as e: fail("DnsResolver",str(e)[:80])

try:
    from github_booster.ip_scanner import KNOWN_GITHUB_IPS
    ok(f"IPScanner: {len(KNOWN_GITHUB_IPS)} IP")
except Exception as e: fail("IPScanner",str(e)[:80])

try:
    from github_booster.security_guard import SecurityEngine
    s=SecurityEngine(); ok(f"SecurityEngine: {len(s.get_stats()['active_modules'])} 模块")
except Exception as e: fail("SecurityEngine",str(e)[:80])

try:
    from github_booster.security_interactive import InteractiveSecurityEngine
    ie=InteractiveSecurityEngine(); ok(f"Interactive: {len(ie.rules.get_all_rules())} 规则")
except Exception as e: fail("Interactive",str(e)[:80])

# 4. 代码质量
print("\n[4/5] 代码质量...")
if "while decision[0] is None" in src:
    idx=src.find("while decision[0] is None")
    if "time.sleep" in src[idx:idx+300]: ok("弹窗循环有时间片")
    else: fail("弹窗循环无time.sleep!","会导致CPU100%+假死")
idx_a=src.find("class AsyncExecutor")
if "asyncio.new_event_loop()" in src[idx_a:idx_a+500]: ok("AsyncExecutor独立事件循环")
else: fail("AsyncExecutor共享事件循环","并发冲突")
thrds=re.findall(r'threading\.Thread\([^)]*\)',src)
nd=[t for t in thrds if 'daemon=True' not in t]
if nd: warn(f"{len(nd)}个非守护线程")
else: ok("所有线程daemon=True")

# 5. GUI 实例化
print("\n[5/5] GUI实例化...")
try:
    import tkinter as tk
    root=tk.Tk(); root.withdraw()
    from github_booster.app import GitHubBoosterApp
    app=GitHubBoosterApp(root)
    ok("GUI实例化成功")
    # 测试关键方法
    for m in ["_one_click_optimize","_quick_diagnose","_detect_pollution",
              "_resolve_domain","_batch_resolve","_update_hosts","_view_hosts",
              "_scan_ips","_full_security_check","_check_ssl","_check_arp",
              "_refresh_rules","_refresh_attack_log","_refresh_sandbox",
              "_set_system_dns","_set_proxy","_ping_test"]:
        if hasattr(app,m): ok(f"  方法 {m}")
        else: fail(f"  方法 {m} 不存在")
    root.destroy(); ok("GUI正常关闭")
except Exception as e:
    import traceback; fail("GUI实例化",str(e)[:200]); traceback.print_exc()

# 汇总
print("\n"+"="*60)
print(f"  结果: {len(passed)}通过 {len(warns)}警告 {len(errors)}失败")
print("="*60)
if errors:
    print("\n✗ 需要修复:")
    for e in errors: print(e)
if warns:
    print("\n⚠ 建议处理:")
    for w in warns: print(w)
if not errors: print("\n✅ 全部通过!")
