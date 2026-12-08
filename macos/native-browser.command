#!/usr/bin/env python3
"""Launch a separate native Chrome session with one HTTP proxy and custom browser settings."""

import argparse
import fcntl
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

CHROME = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
PROFILE = Path.home() / "Library/Application Support/PA Home Native Browser"
WINDOW_SIZES = {"desktop": "1200,850", "narrow": "500,850"}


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


def launch(profile, port, zone, language, private, layout):
    profile.mkdir(mode=0o700, exist_ok=True)
    with (profile / ".launcher.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("专用 Chrome 已在运行。退出该专用窗口后，可重新设定参数。", file=sys.stderr)
            return 1
        args = session_args(profile, port, language, private, layout)
        # Keep Chrome's own renderer and network-service sandboxes enabled.
        return subprocess.call([*args, "about:blank"], env={**os.environ, "TZ": zone})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proxy-port", type=int, help="Local HTTP CONNECT proxy's listening port")
    parser.add_argument("--timezone", default="America/Los_Angeles")
    parser.add_argument("--language", default="en-US")
    parser.add_argument("--private", action="store_true")
    parser.add_argument("--layout", choices=WINDOW_SIZES, default="desktop", help="Initial window size")
    options = parser.parse_args()

    if not CHROME.is_file():
        parser.exit(1, "找不到 /Applications 中的 Google Chrome。\n")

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
        except (EOFError, KeyboardInterrupt):
            return 0
        except ValueError:
            parser.error("请输入有效的本机代理端口。")
        if mode not in ("", "1", "2"):
            parser.error("会话只接受 1 或 2。")
        if layout not in ("", "1", "2"):
            parser.error("布局只接受 1 或 2。")
        options.private = mode != "1"
        options.layout = "narrow" if layout == "2" else "desktop"

    if options.proxy_port is None or not 1 <= options.proxy_port <= 65535:
        parser.error("请指定 1–65535 的本机代理端口。")
    try:
        ZoneInfo(options.timezone)
    except (ValueError, ZoneInfoNotFoundError):
        parser.error("请输入 IANA 时区，例如 America/Los_Angeles。")
    if not re.fullmatch(r"[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*", options.language):
        parser.error("请输入语言标签，例如 zh-CN 或 en-US。")

    print(f"专用 Chrome · 127.0.0.1:{options.proxy_port} · {options.timezone} · {options.language}",
          flush=True)
    try:
        if options.private:
            with tempfile.TemporaryDirectory(prefix="pahome-native-chrome-") as directory:
                return launch(Path(directory), options.proxy_port, options.timezone, options.language, True, options.layout)
        return launch(PROFILE, options.proxy_port, options.timezone, options.language, False, options.layout)
    except OSError as exc:
        parser.exit(1, f"启动失败：{exc}\n")


if __name__ == "__main__":
    sys.exit(main())
