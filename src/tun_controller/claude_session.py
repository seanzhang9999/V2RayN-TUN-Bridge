"""Claude web session. Ordinary traffic is denied by the active v2rayN routing profile."""
import json
import copy
import secrets
import os
import subprocess
import tempfile
from pathlib import Path
import sqlite3
import time

from tun_controller.physical_egress import PhysicalEgress
from tun_controller.v2rayn_route_writer import (
    _decode_rule_set, _encode_rule_set, _select_active_route, _write_route_backup,
)

DOMAINS = ["domain:claude.ai", "domain:claudeusercontent.com"]
RULE_ID = "tun-bridge-claude-web-deny"


def configure(app, enabled, backup, block_api=False):
    gui = json.loads((app / "guiConfigs/guiNConfig.json").read_text("utf-8-sig"))
    db = sqlite3.connect((app / "guiConfigs/guiNDB.db").resolve().as_uri() + "?mode=rw", uri=True)
    db.row_factory = sqlite3.Row
    try:
        with db:
            db.execute("BEGIN IMMEDIATE")
            row = _select_active_route(db, gui)
            raw = row["ruleSet"]
            container, items = _decode_rule_set(raw)
            rules = [r for r in items if r.get("Id") != RULE_ID]
            if enabled:
                rules.insert(0, {"Id": RULE_ID, "Enabled": True, "Remarks": "Bridge · Claude 网页隔离",
                                 "OutboundTag": "block", "Domain": DOMAINS + (["full:api.anthropic.com"] if block_api else [])})
            if rules != items:
                backup.mkdir(parents=True, exist_ok=True)
                _write_route_backup(backup / f"claude-before-{time.time_ns()}.json", row, raw)
                db.execute("UPDATE RoutingItem SET ruleSet=?,ruleNum=? WHERE id=?",
                           (_encode_rule_set(container, rules), len(rules), row["id"]))
    finally:
        db.close()


def ordinary_blocked(config, app_root=None):
    rules = config.get("routing", {}).get("rules", [])
    if not rules:
        return False
    core_processes = {"xray/", "self/"}
    if app_root is not None:
        core_processes.add(str(app_root / "bin/sing_box/sing-box.exe").casefold())
        core_processes.add(str(app_root / "bin/Xray/xray.exe").casefold())
    for rule in rules:
        if rule.get("outboundTag") == "block" and "domain" not in rule:
            continue
        if rule.get("port") == "53" or (rule.get("process") and
                all(str(process).casefold() in core_processes for process in rule["process"])):
            continue
        break
    return (set(rule) <= {"type", "outboundTag", "domain", "ruleTag"}
            and set(rule.get("domain", [])) in (set(DOMAINS), set(DOMAINS) | {"full:api.anthropic.com"})
            and any(o.get("protocol") == "blackhole" and o.get("tag") == rule.get("outboundTag")
                    for o in config["outbounds"]))


def chrome_command(profile, port, start_url):
    for variable in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        base = os.environ.get(variable)
        if base:
            exe = Path(base) / "Google/Chrome/Application/chrome.exe"
            if exe.is_file():
                break
    else:
        raise RuntimeError("未找到安装的 Google Chrome")
    return [str(exe), f"--user-data-dir={profile}", "--incognito", "--no-first-run",
            "--disable-background-mode", "--disable-background-networking", "--disable-sync",
            "--lang=en-US", "--disable-quic",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            f"--proxy-server=http://127.0.0.1:{port}", "--proxy-bypass-list=<-loopback>",
            start_url]


def write_timezone_page(profile):
    page = Path(profile) / "session-check.html"
    page.write_text("""<!doctype html><meta charset="utf-8"><html lang="zh-CN">
<title>Chrome 专用会话检查</title><h1>网页时区检查</h1>
<p id="result"></p><button onclick="check()">重新检查</button>
<a id="open" hidden href="https://claude.ai/" rel="noreferrer">进入 Claude</a>
<script>
function check() {
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const winter = new Date("2026-01-15T12:00:00Z").getTimezoneOffset();
  const summer = new Date("2026-07-15T12:00:00Z").getTimezoneOffset();
  const ok = zone === "America/Los_Angeles" && winter === 480 && summer === 420;
  document.getElementById("result").textContent =
    "实际时区 " + zone + "，冬季 / 夏季偏移（UTC 减本地，分钟）：" + winter + " / " + summer +
    (ok ? "。符合 Palo Alto 时区。" : "。需要 America/Los_Angeles（480 / 420）。");
  document.getElementById("open").hidden = !ok;
}
check();</script></html>""", encoding="utf8")
    return page.as_uri()


def launch(path, stop, notify, credential, *, remember=False):
    from xray_direct import verify_core
    from local_access import ROOT, read

    def guarded():
        hb = read(ROOT / "guard-heartbeat.json")
        return hb.get("on") and hb.get("tunLuid") and 0 <= time.time()-hb.get("at", 0) < 15

    def load():
        return json.loads(path.read_text("utf-8-sig"))

    cfg = load()
    if not guarded():
        raise RuntimeError("请先开启保护，并确认控制台已识别 v2rayN TUN 或 Bridge TUN。")
    if not ordinary_blocked(cfg, path.parents[1]):
        raise RuntimeError("Xray 生成配置尚未包含优先拦截 Claude 的规则。请确认已启用网页隔离，并在 v2rayN 重新加载当前路由。")
    # Refuse launch if either ordinary path can still complete authenticated TLS.
    curl = str(Path(os.environ["SystemRoot"]) / "System32/curl.exe")
    for options in (["--noproxy", "" ,"--proxy", "socks5h://127.0.0.1:1081"], ["--noproxy", "*"]):
        probe = subprocess.run([curl, "--disable", *options, "--head", "--max-time", "5",
                                "--silent", "--output", "NUL", "--write-out", "%{http_code}",
                                "https://claude.ai/"], capture_output=True, timeout=7,
                               creationflags=subprocess.CREATE_NO_WINDOW)
        if probe.stdout.strip() != b"000":
            raise RuntimeError("普通入口仍能访问 Claude 或检测结果未知，请核对路由。")
    # Use the same remote node without entering the ordinary blocked 1081 route.
    proxy = next((o for o in cfg["outbounds"] if o.get("tag") == "proxy"), {})
    if proxy.get("protocol") not in {"vless","vmess","trojan","shadowsocks"} or "proxySettings" in proxy:
        raise RuntimeError("本版本需要可独立使用的 Xray 远程节点。")
    relay = PhysicalEgress(path.parents[1], "", {})
    verify_core(relay.exe)
    token = secrets.token_urlsafe(32)
    settings = {"inbounds":[{"listen":"127.0.0.1","port":relay.port,"protocol":"http",
                             "settings":{"accounts":[{"user":"session","pass":token}]}}],
                "dns":{"servers":["https://1.1.1.1/dns-query"],"hosts":{}},
                "outbounds":[proxy]}
    # Pin the current node only, using the guard's verified endpoint.
    hb = read(ROOT / "guard-heartbeat.json")
    if hb.get("host") and hb.get("addresses"):
        settings["dns"]["hosts"]["full:" + hb["host"]] = hb["addresses"]
    # With native Xray TUN, delegate the connection to the node to the running
    # core. Only the inner authenticated session handles browser destinations.
    if any(i.get("protocol") == "tun" and i.get("settings", {}).get("name") == "xray_tun"
           for i in cfg.get("inbounds", [])):
        inner = copy.deepcopy(proxy)
        stream = inner.setdefault("streamSettings", {})
        sockopt = stream.setdefault("sockopt", {})
        if sockopt.get("dialerProxy"):
            raise RuntimeError("当前节点已配置代理链，无法建立独立会话")
        sockopt.pop("interface", None)
        sockopt["dialerProxy"] = "session-underlay"
        node = inner["settings"]
        servers = node.get("vnext") or node.get("servers") or [node]
        if len(servers) != 1 or servers[0].get("address") != hb.get("host") or not hb.get("addresses"):
            raise RuntimeError("专用会话尚未确认当前节点地址")
        if stream.get("tlsSettings", {}).get("serverName") and stream.get("xhttpSettings", {}).get("host"):
            servers[0]["address"] = hb["addresses"][0]
        settings["outbounds"] = [inner, {"tag":"session-underlay", "protocol":"socks",
            "settings":{"servers":[{"address":"127.0.0.1","port":1081}]}}]
    def valid():
        if not guarded():
            raise RuntimeError("出站保护心跳失效或 TUN 已停止，已关闭专用会话。")
        if load() != cfg:
            raise RuntimeError("v2rayN 配置已变化，请重新启动专用会话。")
        if relay.process.poll() is not None:
            raise RuntimeError("专用代理进程已退出，请重新启动专用会话。")
        return True

    try:
        relay.start_config(settings)
        # Check through the authenticated session relay before showing a window.
        trace_url = "https://www.cloudflare.com/cdn-cgi/trace"
        check = subprocess.run([curl, "--disable", "--config", "-", "--noproxy", "",
                                "--proxy", f"http://127.0.0.1:{relay.port}", "--fail",
                                "--silent", "--max-time", "12", trace_url],
                               input=f'proxy-user = "session:{token}"\n'.encode(),
                               capture_output=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW)
        country = next((line[4:] for line in check.stdout.splitlines() if line.startswith(b"loc=")), b"")
        region = (country.decode("ascii") if check.returncode == 0 and len(country) == 2
                  and country.isalpha() else "未知")
        notify(f"专用代理出口：{region}，正在打开本地时区检查页。")
        if stop.is_set() or not valid():
            return
        from tun_controller.bridge_wsl import launch_guest
        launch_guest(relay.port, stop, valid, credential, token, remember=remember)
    finally:
        relay.close()
