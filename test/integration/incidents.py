"""Run an isolated login incident through MCP, ingest, SQLite and a mock webhook."""
import json
import os
import re
import secrets
import subprocess
import time
import urllib.request
from pathlib import Path


def docker(*args):
    return subprocess.check_output(['docker', *args], text=True).strip()


keys = {k: secrets.token_hex(32) for k in ('READ_TOKEN', 'MCP_WRITE_TOKEN', 'INGEST_TOKEN')}
os.environ.update(keys)
app = docker('run', '-d', '--rm', '--read-only', '--cap-drop=ALL', '-v', '/data',
             '-p', '127.0.0.1::8080', '-e', 'READ_TOKEN', '-e', 'MCP_WRITE_TOKEN',
             '-e', 'INGEST_TOKEN', '-e', 'WEBHOOK_REDACT=1', '-e', 'ALLOW_HTTP_WEBHOOK=1',
             '-e', 'WEBHOOK_URL=http://127.0.0.1:9102/test',
             os.getenv('LOGPORT_IMAGE', 'ds-logport:dev'))
mock = None
try:
    base = 'http://127.0.0.1:' + docker('port', app, '8080/tcp').split(':')[-1]

    def api(path, key, data=None):
        req = urllib.request.Request(base + path, data=json.dumps(data).encode() if data else None,
            headers={'Authorization': 'Bearer ' + keys[key], 'Content-Type': 'application/json',
                     'Accept': 'application/json, text/event-stream'})
        with urllib.request.urlopen(req, timeout=10) as res:
            return json.loads(res.read() or 'null')

    def call(name):
        return api('/mcp', 'MCP_WRITE_TOKEN', dict(jsonrpc='2.0', id=1, method='tools/call',
            params=dict(name=name, arguments=rule)))['result']['structuredContent']

    mock = docker('run', '--rm', '-d', '--network=container:' + app, 'python:3.13-alpine',
        'python', '-u', '-c', """
import http.server, json
class Mock(http.server.BaseHTTPRequestHandler):
 def do_POST(self):
  data=json.loads(self.rfile.read(int(self.headers['content-length'])))
  assert data['device']=='NAS' and data['message']==data['rule']=='Login'
  print('received')
  self.send_response(204)
  self.end_headers()
http.server.HTTPServer(('127.0.0.1',9102),Mock).serve_forever()
""")
    text = (Path(__file__).resolve().parents[2] / 'web/app.js').read_text()
    pattern = re.search("match:'(failed to sign in[^']+)'", text)[1]
    rule = dict(name='Login', device='NAS|RO-.*|AP-.*|SW-.*', device_regex=True,
                shared=True, quiet=True, cooldown=300, regex=True, match=pattern)
    assert call('create_rule')['active']
    for device, msg in [('NAS', 'Failed to send email. authentication failed'),
                        ('other', 'failed to sign in'), ('NAS', 'Failed to sign in'),
                        ('RO-1', 'ADMIN-LOGIN_ALERT: login denied'),
                        ('SW-1', 'Bad password attempt for user'),
                        ('AP-1', 'dropbear: bad public key')]:
        api('/api/v1/ingest', 'INGEST_TOKEN', dict(device=device, message=msg))
    preview = call('preview_rule')
    assert preview['hits_24h'] == 4 and preview['alerts_24h'] == 1, preview
    for _ in range(50):
        if not api('/api/v1/stats', 'READ_TOKEN')['pending']:
            break
        time.sleep(.2)
    assert docker('logs', mock).count('received') == 1
    assert api('/api/v1/stats', 'READ_TOKEN')['pending'] == 0
    print('Four devices, six events, four matches, one redacted webhook OK')
finally:
    if mock:
        docker('rm', '-f', mock)
    docker('rm', '-f', app)
