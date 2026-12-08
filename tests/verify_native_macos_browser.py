"""Run the native launcher arguments in Chrome against two local HTTP servers."""

import http.server
import json
import os
from pathlib import Path
import re
import runpy
import socket
import subprocess
import tempfile
import threading

launcher = runpy.run_path(str(Path(__file__).resolve().parents[1] / "macos/native-browser.command"))
CHROME = launcher["CHROME"]
session_args = launcher["session_args"]

PAGE = b"""<!doctype html><meta charset="utf-8"><pre id="result"></pre><script>
const getZone = () => [Intl.DateTimeFormat().resolvedOptions().timeZone,
  ...[0,6].map(m => new Date(Date.UTC(2026,m,15)).getTimezoneOffset())];
const worker = new Worker(URL.createObjectURL(new Blob(
  ['postMessage(('+getZone.toString()+')())'], {type:'text/javascript'})));
const workerZone = new Promise(resolve => worker.onmessage = e => resolve(e.data));
async function probe(url) {
  try {
    return await (await fetch(url, {cache:'no-store', signal:AbortSignal.timeout(3000)})).text();
  } catch (error) {
    return error.name;
  }
}
(async () => {
  const resultData = {page:getZone(), worker:await workerZone, language:navigator.language, width:window.outerWidth, mobile:navigator.userAgentData.mobile};
  resultData.before = await probe('/before');
  resultData.httpAfter = await probe('/after');
  resultData.httpsAfter = await probe('https://' + location.host + '/after');
  result.textContent = JSON.stringify(resultData);
})();
</script>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def send_body(self, content, content_type="text/plain", status=200):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)


class Witness(http.server.ThreadingHTTPServer):
    def __init__(self):
        self.hits = 0
        super().__init__(("127.0.0.1", 0), WitnessHandler)

    def get_request(self):
        connection = super().get_request()
        self.hits += 1
        return connection


class WitnessHandler(Handler):
    def do_GET(self):
        self.send_body(b"direct-witness")


class Relay(http.server.ThreadingHTTPServer):
    def __init__(self, origin):
        self.origin = origin
        self.connections = set()
        self.lock = threading.Lock()
        super().__init__(("127.0.0.1", 0), RelayHandler)

    def get_request(self):
        connection, address = super().get_request()
        with self.lock:
            self.connections.add(connection)
        return connection, address

    def close_request(self, request):
        with self.lock:
            self.connections.discard(request)
        super().close_request(request)

    def cut(self, final_response_connection):
        self.shutdown()
        self.server_close()
        with self.lock:
            for connection in self.connections - {final_response_connection}:
                try:
                    connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass


class RelayHandler(Handler):
    def do_GET(self):
        if self.path == self.server.origin + "/":
            self.send_body(PAGE, "text/html; charset=utf-8")
        elif self.path == self.server.origin + "/before":
            self.server.cut(self.connection)
            self.send_body(b"via-test-proxy")
        else:
            self.send_body(b"", status=404)


def serve(server):
    worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    worker.start()
    return worker


def dump_dom(args, url, zone):
    run = subprocess.run(
        [*args, "--headless", "--dump-dom", "--virtual-time-budget=8000", "--timeout=10000", url],
        capture_output=True, text=True, timeout=22, env={**os.environ, "TZ": zone},
    )
    if run.returncode:
        raise RuntimeError(run.stderr[-2000:])
    if not run.stdout:
        raise RuntimeError("Chrome returned no page: " + run.stderr[-1000:])
    return run.stdout


def test_case(zone, offsets, language, layout, width):
    with Witness() as witness, tempfile.TemporaryDirectory() as profile:
        serve(witness)
        try:
            origin = f"http://127.0.0.1:{witness.server_port}"
            control_args = session_args(Path(profile) / "control", 1, language, False)
            control_args.remove("--proxy-server=http://127.0.0.1:1")
            control = dump_dom([*control_args, "--no-proxy-server"], origin + "/control", zone)
            assert "direct-witness" in control and witness.hits > 0
            direct_control = witness.hits
            with Relay(origin) as relay:
                thread = serve(relay)
                try:
                    args = session_args(Path(profile) / "isolated", relay.server_port, language, True, layout)
                    html = dump_dom(args, origin + "/", zone)
                finally:
                    if thread.is_alive():
                        relay.shutdown()
                    thread.join(timeout=2)
            match = re.search(r'<pre id="result">([^<]+)</pre>', html)
            if not match:
                raise RuntimeError("Chrome returned no complete test result: " + html[:600])
            result = json.loads(match.group(1))
            result.update(direct_control_connections=direct_control,
                          browser_direct_connections=witness.hits - direct_control)
            print(json.dumps(result, ensure_ascii=False), flush=True)
            assert result["page"] == result["worker"] == [zone, *offsets]
            assert result["language"].lower() == language.lower()
            assert result["width"] == width
            assert result["mobile"] is False
            assert result["before"] == "via-test-proxy"
            assert result["httpAfter"] == result["httpsAfter"] == "TypeError"
            assert result["browser_direct_connections"] == 0
        finally:
            witness.shutdown()


if __name__ == "__main__":
    test_case("America/Los_Angeles", (480, 420), "en-US", "desktop", 1200)
    test_case("Asia/Tokyo", (-540, -540), "zh-CN", "narrow", 500)
