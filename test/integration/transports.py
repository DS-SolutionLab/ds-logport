"""Smoke test for TLS, token separation, JSON ingest and persistence."""
import json, os, secrets, ssl, socket, subprocess, tempfile, time, urllib.request, urllib.error
from pathlib import Path
def run(*cmd):
    return subprocess.check_output(cmd,text=True).strip()
def docker(*cmd):
    return run('docker',*cmd)
def request(path,key,data=None):
    req=urllib.request.Request(url+path, data=json.dumps(data).encode() if data else None,headers={'Content-Type':'application/json','Authorization':'Bearer '+key})
    try:
        with urllib.request.urlopen(req,timeout=4) as r:
            return r.status,r.read()
    except urllib.error.HTTPError as error:
        return error.code,b''
with tempfile.TemporaryDirectory() as d:
    Path(d).chmod(0o755)
    key=secrets.token_hex(32)
    read=secrets.token_hex(32)
    os.environ.update(INGEST_TOKEN=key,READ_TOKEN=read)
    run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost','-keyout',d+'/key','-out',d+'/cert')
    Path(d+'/key').chmod(0o644)
    name=docker('run','-d','--read-only','--cap-drop=ALL','-v','/data','-v',d+':/tls:ro','-p','127.0.0.1::8080','-p','127.0.0.1::6514','-e','READ_TOKEN','-e','INGEST_TOKEN','-e','SYSLOG_TLS_ADDR=:6514','-e','SYSLOG_CERT_FILE=/tls/cert','-e','SYSLOG_KEY_FILE=/tls/key',os.getenv('LOGPORT_IMAGE','ds-logport:dev'))
    try:
        if docker('inspect','-f','{{.State.Running}}',name) != 'true':
            raise RuntimeError(docker('logs',name))
        url='http://127.0.0.1:'+docker('port',name,'8080/tcp').split(':')[-1]
        for _ in range(50):
            try:
                with urllib.request.urlopen(url,timeout=1):
                    break
            except (OSError, urllib.error.URLError):
                time.sleep(.1)
        else:
            raise RuntimeError(docker('logs',name))
        ctx=ssl.create_default_context(cafile=d+'/cert')
        with socket.create_connection(('127.0.0.1',int(docker('port',name,'6514/tcp').split(':')[-1]))) as tcp:
            with ctx.wrap_socket(tcp,server_hostname='localhost') as s:
                msg=b'<11>AP-Demo first\nsecond'
                s.sendall(str(len(msg)).encode()+b' '+msg)
                s.unwrap()
        deadline=time.monotonic()+5
        while True:
            logs=json.loads(request('/api/v1/events',read)[1])
            if any(e['raw']==msg.decode() for e in logs) or time.monotonic()>=deadline:
                break
            time.sleep(.1)
        assert any(e['raw']==msg.decode() for e in logs), (logs,docker('logs',name))
        data={'device':'router-demo','message':'test','severity':4}
        assert request('/api/v1/ingest',read,data)[0]==401
        assert request('/api/v1/stats',key)[0]==401
        assert request('/api/v1/ingest',key,data)[0]==204
        deadline=time.monotonic()+5
        while True:
            logs=json.loads(request('/api/v1/events',read)[1])
            if len(logs)==2 or time.monotonic()>=deadline:
                break
            time.sleep(.1)
        assert len(logs)==2
        assert any(e['device']=='router-demo' and e['level']==4 for e in logs)
        print('TLS, octet counting, JSON, token isolation OK')
    finally:
        subprocess.run(['docker','rm','-f',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
