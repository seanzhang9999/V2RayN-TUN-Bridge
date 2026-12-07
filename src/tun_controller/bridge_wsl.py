"""Carry a private loopback proxy across WSL stdio. The guest has only loopback."""
import base64
import contextlib
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HEADER = struct.Struct("!cII")
DISTRO = "BridgeChrome"

class Streams:
    def __init__(self, reader, writer, upstream=None, token=None):
        self.reader, self.writer, self.upstream = reader, writer, upstream
        self.auth = (b"Proxy-Authorization: Basic " + base64.b64encode(("session:" + token).encode())
                     if token else None)
        self.pending_headers = {}
        self.output_lock = threading.Lock()
        self.sockets = {}
        self.done = threading.Event()

    def send(self, kind, ident, data=b""):
        with self.output_lock:
            self.writer.write(HEADER.pack(kind, ident, len(data)) + data)
            self.writer.flush()

    def close_socket(self, ident):
        self.pending_headers.pop(ident, None)
        conn = self.sockets.pop(ident, None)
        if conn:
            with contextlib.suppress(OSError):
                conn.shutdown(socket.SHUT_RDWR)
            conn.close()

    def pump(self, ident, conn):
        try:
            while data := conn.recv(32768):
                self.send(b"D", ident, data)
        except (OSError, ValueError):
            pass
        finally:
            self.close_socket(ident)
            with contextlib.suppress(OSError, ValueError):
                self.send(b"C", ident)

    def attach(self, ident, conn):
        self.sockets[ident] = conn
        threading.Thread(target=self.pump, args=(ident,conn), daemon=True).start()

    def read_exact(self, count):
        data = bytearray()
        while len(data) < count:
            chunk = self.reader.read(count - len(data))
            if not chunk:
                break
            data.extend(chunk)
        return bytes(data)

    def run(self):
        try:
            while header := self.read_exact(HEADER.size):
                kind, ident, length = HEADER.unpack(header)
                if length > 32768:
                    break
                data = self.read_exact(length)
                if len(data) != length:
                    break
                if kind == b"O" and self.upstream and len(self.sockets)<256:
                    try:
                        conn = socket.create_connection(("127.0.0.1",self.upstream),timeout=3)
                        conn.settimeout(None)
                        if self.auth:
                            self.pending_headers[ident] = bytearray()
                        self.attach(ident,conn)
                    except OSError:
                        self.send(b"C",ident)
                elif kind == b"D":
                    conn = self.sockets.get(ident)
                    if conn:
                        try:
                            header = self.pending_headers.get(ident)
                            if header is not None:
                                header.extend(data)
                                end = header.find(b"\r\n\r\n")
                                if end > 65536 or (end < 0 and len(header) > 65536):
                                    self.close_socket(ident)
                                    continue
                                if end < 0:
                                    continue
                                lines = bytes(header[:end]).split(b"\r\n")
                                fields = [line for line in lines[1:] if
                                          line.partition(b":")[0].lower() != b"proxy-authorization"]
                                data = b"\r\n".join([lines[0], *fields, self.auth]) + bytes(header[end:])
                                self.pending_headers.pop(ident, None)
                            conn.sendall(data)
                        except OSError:
                            self.close_socket(ident)
                elif kind == b"C":
                    self.close_socket(ident)
        except (OSError, ValueError, struct.error):
            pass
        finally:
            self.done.set()
            for ident in list(self.sockets):
                self.close_socket(ident)


@contextlib.contextmanager
def chrome_profile(remember):
    if not remember:
        with tempfile.TemporaryDirectory(prefix="chrome-") as folder:
            yield Path(folder)
        return
    import fcntl
    root = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
    folder = root / "bridge-chrome" / "claude-profile"
    folder.mkdir(parents=True, mode=0o700, exist_ok=True)
    with (folder / ".session.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("记住登录的专用窗口已在使用") from None
        yield folder


def guest(remember=False, browser_executable="google-chrome"):
    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("Dedicated network namespace required")
    streams = Streams(os.fdopen(os.dup(0), "rb", buffering=0), sys.stdout.buffer)
    threading.Thread(target=streams.run,daemon=True).start()
    with socket.socket() as listener, chrome_profile(remember) as profile:
        listener.bind(("127.0.0.1",0));listener.listen(64);listener.settimeout(.3)
        port=listener.getsockname()[1]
        data=Path(profile)
        prefs=data/"Default"/"Preferences";prefs.parent.mkdir(exist_ok=True)
        if not prefs.exists():
            prefs.write_text(json.dumps({"intl":{"accept_languages":"en-US,en"},"credentials_enable_service":False,
                                     "profile":{"password_manager_enabled":False}}))
        page=data/"start.html"
        page.write_text("""<!doctype html><meta charset="utf-8"><title>专用 Chrome</title>
<p id="zone">检查页面和 Worker 时区…</p><a hidden id="site" href="https://claude.ai/" rel="noreferrer">进入 Claude</a>
<script>const read=()=>[Intl.DateTimeFormat().resolvedOptions().timeZone,...[0,6].map(m=>new Date(Date.UTC(2026,m,15,12)).getTimezoneOffset())];
const w=new Worker(URL.createObjectURL(new Blob(['postMessage(('+read.toString()+')())'],{type:'text/javascript'})));
w.onmessage=e=>{const a=read(),b=e.data;zone.textContent='页面：'+a.join(' / ')+'；Worker：'+b.join(' / ');
site.hidden=![a,b].every(v=>v.join(',')==='America/Los_Angeles,480,420');w.terminate()};</script>""",encoding="utf8")
        args=[browser_executable,"--ozone-platform=x11","--no-first-run","--disable-sync","--disable-gpu",
              "--disable-background-networking","--disable-background-mode","--disable-quic",
              "--force-webrtc-ip-handling-policy=disable_non_proxied_udp","--lang=en-US",
              "--user-data-dir="+str(profile),f"--proxy-server=http://127.0.0.1:{port}",
              "--proxy-bypass-list=<-loopback>",page.as_uri()]
        if not remember:
            args.insert(1, "--incognito")
        browser=subprocess.Popen(args,env=dict(os.environ,TZ="America/Los_Angeles",DISPLAY=os.environ.get("DISPLAY") or ":0"),
                                 stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL)
        ident=0
        try:
            while not streams.done.is_set() and browser.poll() is None:
                try:
                    conn,_=listener.accept()
                except socket.timeout:
                    continue
                ident+=1
                streams.send(b"O",ident)
                streams.attach(ident,conn)
        finally:
            if browser.poll() is None:
                browser.terminate()
                browser.wait(timeout=8)
        if browser.returncode and not streams.done.is_set():
            raise RuntimeError("Chrome exited with code "+str(browser.returncode))


def launch_guest(port, stop, valid, credential, token, *, remember=False):
    args=["wsl.exe","--distribution",DISTRO,"--user","root","--cd","/","--exec",
          "/usr/bin/unshare","--net","--pid","--fork","--kill-child","--mount-proc",
          "/bin/sh","-ec","ip link set lo up; exec runuser -u bridgechrome -- /usr/bin/python3 /opt/bridge-chrome/bridge_wsl.py"]
    if remember:
        args[-1] += " --remember-login"
    proc=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          creationflags=subprocess.CREATE_NO_WINDOW)
    streams=Streams(proc.stdout,proc.stdin,port,token)
    threading.Thread(target=streams.run,daemon=True).start()
    try:
        while not stop.wait(.4):
            if proc.poll() is not None:
                if proc.returncode:
                    raise RuntimeError("WSL Chrome 启动失败，退出码 "+str(proc.returncode))
                break
            valid()
    finally:
        credential("")
        proc.stdin.close()
        try:
            proc.wait(timeout=12)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proc.stdout.close()


if __name__=="__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--remember-login", action="store_true")
    parser.add_argument("--chromium", action="store_true")
    options = parser.parse_args()
    guest(options.remember_login, "/usr/bin/chromium" if options.chromium else "google-chrome")
