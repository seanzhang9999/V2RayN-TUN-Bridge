#!/usr/bin/env python3
"""Launch a separate native Chrome session with one HTTP proxy and custom browser settings."""

import argparse
import fcntl
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

CHROME = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
PROFILE = Path.home() / "Library/Application Support/PA Home Native Browser"
WINDOW_SIZES = {"desktop": "1200,850", "narrow": "500,850"}

# Normal browsing uses a realistic mobile UA. The loopback fixture keeps its
# explicit PAHomeLocalTest marker so external sites never see a test fixture.
MOBILE_UA = (
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Mobile Safari/537.36"
)
MOBILE_METADATA = {
    "platform": "Android", "platformVersion": "14", "architecture": "",
    "model": "Pixel 8", "mobile": True,
}


def session_args(profile, proxy_port, language, private, layout="desktop"):
    args = [
        str(CHROME),
        f"--user-data-dir={profile}",
        f"--proxy-server=http://127.0.0.1:{proxy_port}",
        "--proxy-bypass-list=<-loopback>",
        "--disable-quic",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--no-first-run",
        "--disable-background-networking",
        "--disable-background-mode",
        "--disable-sync",
        f"--lang={language}",
        f"--accept-lang={language}",
        f"--window-size={WINDOW_SIZES[layout]}",
    ]
    if private:
        args.append("--incognito")
    return args


# Use a private debugging pipe so the test override is scoped to a single local target.
LOCAL_MOBILE_PROBE = r"""
const { spawn } = require("node:child_process");
const { args, port, userAgent } = JSON.parse(process.argv[1]);
const browser = spawn(args[0], [...args.slice(1), "--headless", "--remote-debugging-pipe", "about:blank"],
  { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
const input = browser.stdio[3];
const output = browser.stdio[4].setEncoding("utf8");
let buffer = "";
let sequence = 0;
const pending = new Map();

output.on("data", chunk => {
  buffer += chunk;
  let end;
  while ((end = buffer.indexOf("\0")) !== -1) {
    const message = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    const response = pending.get(message.id);
    if (response) {
      pending.delete(message.id);
      if (message.error) response.reject(new Error(message.error.message));
      else response.resolve(message.result);
    }
  }
});
function send(method, params = {}, sessionId) {
  return new Promise((resolve, reject) => {
    const id = ++sequence;
    pending.set(id, { resolve, reject });
    input.write(JSON.stringify({ id, method, params, sessionId }) + "\0", error => {
      if (error) reject(error);
    });
  });
}
const deadline = setTimeout(() => {
  console.error("Chrome 本地 UA 探测超时。");
  process.exitCode = 1;
  browser.kill();
}, 12000);
browser.on("error", error => {
  console.error(error.message);
  process.exitCode = 1;
  clearTimeout(deadline);
});
browser.on("exit", () => {
  clearTimeout(deadline);
  for (const response of pending.values()) response.reject(new Error("Chrome 已退出。"));
});
(async () => {
  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  await send("Emulation.setUserAgentOverride", {
    userAgent,
    userAgentMetadata: {
      platform: "Android", platformVersion: "10", architecture: "",
      model: "PA Home local test", mobile: true
    }
  }, sessionId);
  const result = await send("Page.navigate", { url: `http://127.0.0.1:${port}/ua-probe` }, sessionId);
  if (result.errorText) throw new Error(result.errorText);
})().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
}).finally(() => {
  clearTimeout(deadline);
  browser.kill();
});
"""


# Keep the debugging pipe private. The Node manager stays alive for the whole
# browser session and applies the mobile UA override to every page target,
# including tabs and popups opened after launch.
MOBILE_UA_SESSION = r"""
const { spawn } = require("node:child_process");
const { args, userAgent, metadata, url, noSandbox } = JSON.parse(process.argv[1]);
const launchArgs = noSandbox ? [...args, "--no-sandbox"] : args;
const chromeArgs = [...launchArgs, "--remote-debugging-pipe", "about:blank"];
const browser = spawn(chromeArgs[0], chromeArgs.slice(1), {
  stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"]
});
const input = browser.stdio[3];
const output = browser.stdio[4].setEncoding("utf8");
let buffer = "";
let sequence = 0;
const pending = new Map();
const overridden = new Set();
const queued = new Set();
let setupDone = false;
let overrideChain = Promise.resolve();
function scheduleOverride(targetId) {
  if (overridden.has(targetId) || queued.has(targetId)) return;
  if (!setupDone) {
    queued.add(targetId);
    return;
  }
  overridden.add(targetId);
  overrideChain = overrideChain
    .then(() => applyOverride(targetId))
    .catch(error => console.error(error.message));
}
function send(method, params = {}, sessionId) {
  return new Promise((resolve, reject) => {
    const id = ++sequence;
    pending.set(id, { resolve, reject });
    input.write(JSON.stringify({ id, method, params, sessionId }) + "\0", error => {
      if (error) reject(error);
    });
  });
}
output.on("data", chunk => {
  buffer += chunk;
  let end;
  while ((end = buffer.indexOf("\0")) !== -1) {
    const message = JSON.parse(buffer.slice(0, end));
    buffer = buffer.slice(end + 1);
    const response = pending.get(message.id);
    if (response) {
      pending.delete(message.id);
      if (message.error) response.reject(new Error(message.error.message));
      else response.resolve(message.result);
    } else if (message.method === "Target.targetCreated" &&
               message.params.targetInfo.type === "page") {
      scheduleOverride(message.params.targetInfo.targetId);
    }
  }
});
async function applyOverride(targetId) {
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  await send("Emulation.setUserAgentOverride", {
    userAgent, userAgentMetadata: metadata
  }, sessionId);
}
let ready = false;
const startupTimer = setTimeout(() => {
  if (!ready) {
    console.error("手机 UA 会话启动超时：Chrome 可能不支持 UA 覆盖。");
    browser.kill();
    process.exitCode = 2;
  }
}, 20000);
(async () => {
  await send("Target.setDiscoverTargets", { discover: true });
  const { targetInfos } = await send("Target.getTargets");
  for (const target of targetInfos) {
    if (target.type === "page") scheduleOverride(target.targetId);
  }
  // Apply the override before the first navigation so even the initial page
  // sends the mobile UA and Client Hint to the external site.
  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  overridden.add(targetId);
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  await send("Emulation.setUserAgentOverride", {
    userAgent, userAgentMetadata: metadata
  }, sessionId);
  if (url) {
    const result = await send("Page.navigate", { url }, sessionId);
    if (result.errorText) throw new Error(result.errorText);
  }
  setupDone = true;
  for (const targetId of queued) scheduleOverride(targetId);
  queued.clear();
  await overrideChain;
  ready = true;
  clearTimeout(startupTimer);
  console.log("READY");
})().catch(error => {
  console.error(error.message);
  clearTimeout(startupTimer);
});
browser.on("error", error => {
  console.error(error.message);
  process.exitCode = 1;
});
browser.on("exit", code => {
  clearTimeout(startupTimer);
  if (!ready) console.error("Chrome 启动阶段退出，UA 覆盖未能建立。");
  process.exitCode = code === null ? 1 : code;
});
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => browser.kill());
}
"""


def find_node():
    return shutil.which("node", path=os.pathsep.join([
        os.environ.get("PATH", ""), "/opt/homebrew/bin", "/usr/local/bin",
    ]))


def run_local_mobile_probe(args, port, user_agent):
    node = find_node()
    if node is None:
        raise RuntimeError("手机 UA 测试需要本机 Node.js。")
    settings = json.dumps({"args": args, "port": port, "userAgent": user_agent})
    result = subprocess.run(
        [node, "-e", LOCAL_MOBILE_PROBE, settings], capture_output=True, text=True, timeout=18,
    )
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "本地手机 UA 探测失败。")


def _attempt_mobile_session(node, script, settings, zone, wait_ready):
    """启动一次 CDP 会话。返回 (退出码, 是否收到 READY, stderr 文本)。"""
    proc = subprocess.Popen(
        [node, "-e", script, settings],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        env={**os.environ, "TZ": zone},
    )
    ready = False
    if wait_ready:
        # 在 UA 覆盖真正建立前阻塞读取首行；READY 表示握手成功。
        first = proc.stdout.readline().strip()
        ready = first == "READY"
        if not ready:
            # 启动失败：把 node 的诊断信息并回 stderr。
            if first:
                print(first, file=sys.stderr, flush=True)
    try:
        # READY 后仍可能持续输出（如导航错误），转发到 stderr。
        for line in proc.stdout:
            if line.strip():
                print(line, end="", file=sys.stderr, flush=True)
        rc = proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        rc = proc.wait()
    stderr = proc.stderr.read()
    return rc, ready, stderr


def run_mobile_ua_session(args, user_agent, zone, url=None):
    node = find_node()
    if node is None:
        raise RuntimeError("手机 UA 浏览需要本机 Node.js。")

    def settings(no_sandbox):
        return json.dumps({
            "args": args, "userAgent": user_agent, "metadata": MOBILE_METADATA,
            "url": url, "noSandbox": no_sandbox,
        })

    # 默认保留 Chrome 沙箱；仅当覆盖在启动阶段失败时才降级重试。
    rc, ready, err = _attempt_mobile_session(node, MOBILE_UA_SESSION, settings(False), zone, True)
    if ready:
        return rc
    # 启动阶段未建立覆盖（Chrome 158 等版本在 setUserAgentOverride 时崩溃）。
    print("手机 UA：标准沙箱下覆盖启动失败，降级重试（--no-sandbox）…", file=sys.stderr, flush=True)
    rc, ready, fallback_err = _attempt_mobile_session(
        node, MOBILE_UA_SESSION, settings(True), zone, True)
    if not ready:
        raise RuntimeError((fallback_err or err or "手机 UA 浏览启动失败。").strip())
    return rc


def local_ua_test(mode, show_page=True):
    received = {}
    probe_received = threading.Event()
    # Deliberately mark the mobile UA as a test fixture.
    mobile_ua = (
        "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/100.0.0.0 Mobile Safari/537.36 PAHomeLocalTest/1.0"
    )

    class LocalPage(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            if self.path == origin + "/ua-probe":
                for name in ("User-Agent", "Sec-CH-UA-Mobile"):
                    received[name] = self.headers.get(name, "")
            elif self.path != origin + "/ua-result" or not received:
                self.send_error(404)
                return
            values = "".join(
                f"<dt>{name}</dt><dd>{escape(value or '未发送')}</dd>"
                for name, value in received.items()
            )
            label = "手机测试 UA" if mode == "mobile" else "电脑 UA"
            page = f"""<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<title>本地 User-Agent 测试</title><meta name="viewport" content="width=device-width">
<style>
body {{font: 16px/1.6 system-ui; margin: 3rem auto; max-width: 52rem; padding: 0 1.25rem}}
dt {{font-weight: bold; margin-top: 1rem}}
dd {{margin: 0; padding: .75rem; background: #f1f2f4; overflow-wrap: anywhere}}
</style>
<h1>本地 User-Agent 测试</h1>
<p>选择：{label}。以下为测试请求到达本机服务器时的请求头。</p>
<dl>{values}</dl>""".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(page)
            if self.path == origin + "/ua-probe":
                probe_received.set()

    # This listener answers only its two fixture URLs and never forwards a request.
    with ThreadingHTTPServer(("127.0.0.1", 0), LocalPage) as server:
        origin = f"http://127.0.0.1:{server.server_port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory(prefix="pahome-ua-test-") as folder:
                profile = Path(folder)
                args = session_args(profile / "probe", server.server_port, "zh-CN", True)
                if mode == "mobile":
                    run_local_mobile_probe(args, server.server_port, mobile_ua)
                else:
                    with subprocess.Popen(
                        [*args, "--headless", origin + "/ua-probe"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    ) as probe:
                        try:
                            probe_received.wait(timeout=15)
                        finally:
                            if probe.poll() is None:
                                probe.terminate()
                                try:
                                    probe.wait(timeout=5)
                                except subprocess.TimeoutExpired:
                                    probe.kill()
                if not received.get("User-Agent"):
                    raise RuntimeError("本机测试页未收到 User-Agent 请求头。")
                expected_hint = "?1" if mode == "mobile" else "?0"
                if received.get("Sec-CH-UA-Mobile") != expected_hint:
                    actual_hint = received.get("Sec-CH-UA-Mobile") or "未发送"
                    raise RuntimeError(f"本机收到的 Sec-CH-UA-Mobile 为 {actual_hint}，预期 {expected_hint}。")
                if show_page:
                    print(f"网页收到的 User-Agent：{received['User-Agent']}", flush=True)
                    report_args = session_args(profile / "report", server.server_port, "zh-CN", True)
                    subprocess.run([*report_args, origin + "/ua-result"], check=True)
        finally:
            server.shutdown()
            thread.join()
    return received


def launch(profile, port, zone, language, private, layout, mobile_ua=False):
    profile.mkdir(mode=0o700, exist_ok=True)
    with (profile / ".launcher.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("专用 Chrome 已在运行。退出该专用窗口后，可重新设定参数。", file=sys.stderr)
            return 1
        args = session_args(profile, port, language, private, layout)
        if mobile_ua:
            return run_mobile_ua_session(args, MOBILE_UA, zone)
        # Keep Chrome's own renderer and network-service sandboxes enabled.
        return subprocess.call([*args, "about:blank"], env={**os.environ, "TZ": zone})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proxy-port", type=int, help="Local HTTP CONNECT proxy's listening port")
    parser.add_argument("--timezone", default="America/Los_Angeles")
    parser.add_argument("--language", default="en-US")
    parser.add_argument("--private", action="store_true")
    parser.add_argument("--layout", choices=WINDOW_SIZES, default="desktop", help="Initial window size")
    parser.add_argument("--mobile-ua", action="store_true",
                        help="Apply mobile User-Agent and Client Hints during normal browsing")
    parser.add_argument("--ua-test", choices=("desktop", "mobile"), help="Show received headers on a local test page")
    options = parser.parse_args()

    if not CHROME.is_file():
        parser.exit(1, "找不到 /Applications 中的 Google Chrome。\n")

    if len(sys.argv) == 1:
        try:
            purpose = input("启动 [1 正常浏览 / 2 本地 UA 测试，默认 1] > ").strip()
            if purpose == "2":
                device = input("User-Agent [1 电脑 / 2 手机，默认 1] > ").strip()
                if device not in ("", "1", "2"):
                    parser.error("User-Agent 只接受 1 或 2。")
                options.ua_test = "mobile" if device == "2" else "desktop"
            elif purpose not in ("", "1"):
                parser.error("启动选项只接受 1 或 2。")
        except (EOFError, KeyboardInterrupt):
            return 0

    if options.ua_test:
        try:
            local_ua_test(options.ua_test)
            return 0
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            parser.exit(1, f"本地 UA 测试失败：{exc}\n")

    if len(sys.argv) == 1:
        try:
            port = input("本机 HTTP CONNECT 代理端口（回车取消）> ").strip()
            if not port:
                return 0
            options.proxy_port = int(port)
            options.timezone = input(f"浏览器时区 [{options.timezone}] > ").strip() or options.timezone
            options.language = input(f"浏览器语言 [{options.language}] > ").strip() or options.language
            mode = input("会话 [1 记住登录 / 2 无痕，默认 2] > ").strip()
            layout = input("布局 [1 电脑 / 2 手机窄屏预览，默认 1] > ").strip()
            ua_choice = input("User-Agent [1 电脑 / 2 手机，默认跟随布局] > ").strip()
        except (EOFError, KeyboardInterrupt):
            return 0
        except ValueError:
            parser.error("请输入有效的本机代理端口。")
        if mode not in ("", "1", "2"):
            parser.error("会话只接受 1 或 2。")
        if layout not in ("", "1", "2"):
            parser.error("布局只接受 1 或 2。")
        if ua_choice not in ("", "1", "2"):
            parser.error("User-Agent 只接受 1 或 2。")
        options.private = mode != "1"
        options.layout = "narrow" if layout == "2" else "desktop"
        options.mobile_ua = ua_choice == "2" if ua_choice else options.layout == "narrow"

    if options.proxy_port is None or not 1 <= options.proxy_port <= 65535:
        parser.error("请指定 1–65535 的本机代理端口。")
    try:
        ZoneInfo(options.timezone)
    except (ValueError, ZoneInfoNotFoundError):
        parser.error("请输入 IANA 时区，例如 America/Los_Angeles。")
    if not re.fullmatch(r"[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*", options.language):
        parser.error("请输入语言标签，例如 zh-CN 或 en-US。")

    mobile_ua = options.mobile_ua or options.layout == "narrow"
    print(f"专用 Chrome · 127.0.0.1:{options.proxy_port} · {options.timezone} · {options.language}"
          f" · {'手机 UA' if mobile_ua else '电脑 UA'}", flush=True)
    try:
        if options.private:
            with tempfile.TemporaryDirectory(prefix="pahome-native-chrome-") as directory:
                return launch(Path(directory), options.proxy_port, options.timezone,
                              options.language, True, options.layout, mobile_ua)
        return launch(PROFILE, options.proxy_port, options.timezone,
                      options.language, False, options.layout, mobile_ua)
    except OSError as exc:
        parser.exit(1, f"启动失败：{exc}\n")


if __name__ == "__main__":
    sys.exit(main())
