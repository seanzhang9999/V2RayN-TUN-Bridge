"""Local acceptance harness for the live WSL stdio transport, without CDP or login."""
import contextlib,http.server,json,os,pathlib,socket,subprocess,sys,threading,time

class Server(http.server.ThreadingHTTPServer):
    daemon_threads=True

if sys.platform=='win32':
    sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'src'))
    from tun_controller.bridge_wsl import Streams
    class Up(http.server.BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def do_GET(self):
            if '/before' not in self.path:self.send_error(404);return
            self.server.shutdown()
            self.server.server_close()
            self.send_response(200);self.send_header('Access-Control-Allow-Origin','*');self.end_headers()
            self.wfile.write(b'via-windows-relay')
    upstream=Server(('127.0.0.1',0),Up)
    threading.Thread(target=upstream.serve_forever,daemon=True).start()
    cmd=['wsl.exe','-d','BridgeChrome','-u','root','--cd','/','--exec','unshare','--net','--pid','--fork','--kill-child','--mount-proc','sh','-ec','ip link set lo up; exec runuser -u bridgechrome -- python3 /opt/bridge-chrome/verify_wsl.py']
    if len(sys.argv) == 3:
        import uuid
        mode, group = sys.argv[1:]
        assert mode in ('first','again','private','return') and str(uuid.UUID(group)) == group
        cmd[-1] += f' {mode} {group}'
    proc=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    st=Streams(proc.stdout,proc.stdin,upstream.server_port)
    threading.Thread(target=st.run,daemon=True).start()
    def monitor():
        for l in proc.stderr:
            if b'BRIDGE_RESULT' in l or b'Fatal Python' in l or b'Traceback' in l:print(l.decode('utf8','replace').strip(),flush=True)
    t=threading.Thread(target=monitor,daemon=True);t.start()
    try:rc=proc.wait(timeout=45)
    finally:
        proc.stdin.close()
        if proc.poll() is None:proc.terminate()
    t.join(3)
    sys.exit(rc)
else:
    import bridge_wsl
    class Witness(http.server.BaseHTTPRequestHandler):
        hits=0
        def log_message(self,*a):pass
        def do_GET(self):
            type(self).hits+=1
            self.send_response(200);self.send_header('Access-Control-Allow-Origin','*');self.end_headers()
            self.wfile.write(b'direct')
    target=Server(('127.0.0.1',0),Witness)
    threading.Thread(target=target.serve_forever,daemon=True).start()
    import urllib.request
    assert urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f'http://127.0.0.1:{target.server_port}/control').read()==b'direct'
    Witness.hits=0
    mode = sys.argv[1] if len(sys.argv) == 3 else 'private'
    if len(sys.argv) == 3:
        os.environ['XDG_DATA_HOME'] = '/tmp/bridge-chrome-qa-' + sys.argv[2]
    result={};done=threading.Event()
    class Reporter(http.server.BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def do_POST(self):
            result.update(json.loads(self.rfile.read(int(self.headers['Content-Length']))))
            self.send_response(204);self.end_headers();done.set()
        def do_GET(self):
            page="""<script>
const tz=()=>[Intl.DateTimeFormat().resolvedOptions().timeZone,...[0,6].map(m=>new Date(Date.UTC(2026,m,15,12)).getTimezoneOffset())];
const w=new Worker(URL.createObjectURL(new Blob(['postMessage(('+tz.toString()+')())'],{type:'text/javascript'})));
w.onmessage=async e=>{let r={page:tz(),worker:e.data,cookie:document.cookie};document.cookie="qa=remembered; Max-Age=3600; SameSite=Lax";try {
r.before=await (await fetch('http://127.0.0.1:PORT/before')).text();
try {r.after=await (await fetch('http://127.0.0.1:PORT/after',{signal:AbortSignal.timeout(7000)})).text()}catch(x){r.after=x.name}
}catch(x){r.error=x.name}
await fetch('/result',{method:'POST',body:JSON.stringify(r)})};
</script>""".replace('PORT',str(target.server_port))
            self.send_response(200);self.send_header('Content-Type','text/html');self.end_headers();self.wfile.write(page.encode())
    reporter=Server(('127.0.0.1',0),Reporter)
    threading.Thread(target=reporter.serve_forever,daemon=True).start()
    real=subprocess.Popen
    def start(args,**kw):
        if args[0]!='google-chrome':return real(args,**kw)
        args=list(args);idx=args.index('--proxy-bypass-list=<-loopback>')
        args[idx]+=f';localhost:{reporter.server_port}'
        args[-1]=f'http://localhost:{reporter.server_port}/'
        proc=real(args,**kw)
        def finish():
            done.wait(25);proc.terminate()
        threading.Thread(target=finish,daemon=True).start()
        return proc
    subprocess.Popen=start
    try:
        try:bridge_wsl.guest(remember=mode!="private")
        except RuntimeError:
            if not done.is_set():raise
    finally:
        result.update(direct_hits=Witness.hits,interfaces=[name for _,name in socket.if_nameindex()])
        print('BRIDGE_RESULT '+json.dumps(result),file=sys.stderr,flush=True)
    assert result.get('before')=='via-windows-relay' and result.get('after')=='TypeError' and not Witness.hits
    assert ('qa=remembered' in result['cookie']) == (mode in ('again','return'))
    assert result['page']==result['worker']==['America/Los_Angeles',480,420]
