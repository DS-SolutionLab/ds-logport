"""Reproducible load test in Docker. Needs only Python and Docker.

Starts DS LogPort with the limits from deploy/compose.yaml, creates rules and
sends synthetic syslog from a second container on the same Docker network, so
host port forwarding does not distort the result. For every phase it reports
sent and stored messages, loss, drain time, API latency under load and peak
memory. Settings via environment:

  LOGPORT_IMAGE  image under test (ds-logport:dev)
  LOAD_CPUS      CPU limit for LogPort (2)
  LOAD_RATES     UDP rates in messages per second (250,500,1000,2000)
  LOAD_SECONDS   duration per UDP phase (20)
  LOAD_TCP       messages for the TCP phase at full speed, 0 to skip (50000)
  LOAD_RULES     number of alert rules (10)
  SENDER_IMAGE   image with Python for the sender (python:3.13-alpine)
"""
import base64, hashlib, hmac, json, os, secrets, statistics, struct, subprocess, threading, time, urllib.error, urllib.request

image = os.getenv('LOGPORT_IMAGE', 'ds-logport:dev')
sender_image = os.getenv('SENDER_IMAGE', 'python:3.13-alpine')
cpus = os.getenv('LOAD_CPUS', '2')
rates = [int(r) for r in os.getenv('LOAD_RATES', '250,500,1000,2000').split(',')]
seconds = float(os.getenv('LOAD_SECONDS', '20'))
tcp_count = int(os.getenv('LOAD_TCP', '50000'))
rule_count = int(os.getenv('LOAD_RULES', '10'))
name = 'logport-load-' + secrets.token_hex(4)
volume, network = name + '-data', name + '-net'

SENDER = r'''
import socket, sys, time
proto, rate, total, tag = sys.argv[1], float(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
addr = ('logport', 5514)
if proto == 'udp':
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    send = lambda b: s.sendto(b, addr)
else:
    s = socket.create_connection(addr)
    send = lambda b: s.sendall(b'%d %s' % (len(b), b))
texts = [b'port %d link up, 1000 Mbit/s full duplex', b'DHCP lease renewed for client 10.0.%d.17 on interface lan-1',
         b'wlan: station 02:00:00:00:%02x:01 associated with SSID office', b'session opened for user backup by (uid=%d)',
         b'firewall: blocked TCP 198.51.100.7:51234 -> 10.0.0.%d:22', b'disk temperature %d C within limits']
start = time.perf_counter()
for i in range(total):
    body = b'login failed for user admin from 203.0.113.%d' % (i % 250) if i % 100 == 0 else texts[i % len(texts)] % (i % 250)
    send(b'<%d>1 2026-01-01T00:00:00Z SW-%02d app %d - - %s seq=%d %s' % (8 + i % 8, i % 20, i % 999, tag.encode(), i, body))
    if rate:
        wait = start + (i + 1) / rate - time.perf_counter()
        if wait > 0:
            time.sleep(wait)
if proto == 'tcp':
    s.shutdown(socket.SHUT_WR)
    s.recv(1)
print(total, time.perf_counter() - start)
'''


def docker(*args, **kw):
    return subprocess.check_output(['docker', *args], text=True, **kw).strip()


def totp(secret):
    digest = hmac.new(base64.b32decode(secret), struct.pack('>Q', int(time.time() // 30)), hashlib.sha1).digest()
    o = digest[-1] & 15
    return '%06d' % ((struct.unpack('>I', digest[o:o + 4])[0] & 0x7fffffff) % 1000000)


base, cookie = '', ''


def call(path, body=None, method=None):
    global cookie
    req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None, method=method,
                                 headers={'Content-Type': 'application/json', 'Origin': base, 'Cookie': cookie})
    try:
        res = urllib.request.urlopen(req, timeout=30)
    except urllib.error.HTTPError as err:
        raise RuntimeError('%s %s -> HTTP %d: %s' % (method or 'GET', path, err.code, err.read().decode()[:300]))
    with res:
        for header in res.headers.get_all('Set-Cookie') or []:
            if header.startswith('logport_session='):
                cookie = header.split(';')[0]
        text = res.read().decode()
    return json.loads(text) if text.strip().startswith(('{', '[')) else text


def stored():
    return call('/api/v1/stats')['total']


def drain(before, expected, sent_at):
    """Wait until all expected messages are stored or the count stops growing."""
    last, still = stored(), 0
    while last - before < expected and still < 5:
        time.sleep(1)
        now = stored()
        still = still + 1 if now == last else 0
        last = now
    return last - before, time.time() - sent_at


class Sampler(threading.Thread):
    """Measures API latency and container memory while a phase runs."""

    def __init__(self):
        super().__init__(daemon=True)
        self.latency, self.memory, self.running = [], [], True

    def run(self):
        paths = ['/api/v1/events?limit=100', '/api/v1/events?q=login&limit=100', '/api/v1/stats']
        i = 0
        while self.running:
            t = time.perf_counter()
            call(paths[i % len(paths)])
            self.latency.append((time.perf_counter() - t) * 1000)
            if i % 3 == 0:
                used = docker('stats', '--no-stream', '--format', '{{.MemUsage}}', name).split('/')[0].strip()
                value, unit = float(used.rstrip('KMGiB')), used.lstrip('0123456789.')
                self.memory.append(value * {'KiB': 1 / 1024, 'MiB': 1, 'GiB': 1024}.get(unit, 1))
            i += 1
            time.sleep(0.3)


def pct(values, p):
    values = sorted(values)
    return values[min(len(values) - 1, int(len(values) * p))] if values else 0


def phase(label, proto, rate, total):
    before = stored()
    dropped = call('/api/v1/health')['dropped']
    sampler = Sampler()
    sampler.start()
    out = docker('run', '--rm', '-i', '--network', network, sender_image, 'python', '-', proto, str(rate), str(total), label,
                 input=SENDER)
    sent, elapsed = int(out.split()[0]), float(out.split()[1])
    count, drain_time = drain(before, sent, time.time())
    sampler.running = False
    sampler.join()
    return {'phase': label, 'sent': sent, 'send_rate': sent / elapsed, 'stored': count, 'loss': 100 * (sent - count) / sent,
            'drain': drain_time, 'dropped': call('/api/v1/health')['dropped'] - dropped,
            'p50': statistics.median(sampler.latency), 'p95': pct(sampler.latency, 0.95), 'p99': pct(sampler.latency, 0.99),
            'mem': max(sampler.memory or [0])}


docker('network', 'create', network)
docker('volume', 'create', volume)
try:
    docker('run', '-d', '--name', name, '--network', network, '--network-alias', 'logport', '--read-only', '--cap-drop=ALL',
           '--security-opt=no-new-privileges', '--memory', '256m', '--pids-limit', '100', '--cpus', cpus,
           '-v', volume + ':/data', '-p', '127.0.0.1::8080', image)
    base = 'http://127.0.0.1:%s' % docker('port', name, '8080/tcp').split(':')[-1]
    for _ in range(60):
        try:
            if urllib.request.urlopen(base + '/', timeout=2).status == 200:
                break
        except Exception:
            time.sleep(1)
    begin = call('/api/v1/auth/begin', {'name': 'admin'})
    call('/api/v1/auth/finish', {'name': 'admin', 'password': secrets.token_urlsafe(18), 'ticket': begin['ticket'], 'code': totp(begin['secret'])})
    call('/api/v1/rules', {'name': 'Failed login', 'match': 'login failed', 'cooldown': 60})
    for i in range(1, rule_count):
        rule = {'name': 'Load %d' % i, 'match': 'no-such-text-%d' % i, 'cooldown': 60}
        if i % 3 == 0:
            rule.update(match='error|timeout-%d' % i, regex=True, threshold=5, window=60)
        call('/api/v1/rules', rule)
    docker('pull', '-q', sender_image)

    results = [phase('udp-%d' % r, 'udp', r, int(r * seconds)) for r in rates]
    if tcp_count:
        results.append(phase('tcp-max', 'tcp', 0, tcp_count))
    du = docker('run', '--rm', '-v', volume + ':/data:ro', sender_image, 'du', '-sk', '/data').split()[0]
    incidents = len(call('/api/v1/incidents'))

    print('\nDS LogPort load test · image %s · %s CPU · 256 MiB · %d rules' % (image, cpus, rule_count))
    print('| Phase | Sent | Send rate/s | Stored | Loss | Drain s | Dropped | API p50/p95/p99 ms | Peak MiB |')
    print('|---|---:|---:|---:|---:|---:|---:|---:|---:|')
    for r in results:
        print('| %(phase)s | %(sent)d | %(send_rate).0f | %(stored)d | %(loss).2f %% | %(drain).1f | %(dropped)d | %(p50).0f / %(p95).0f / %(p99).0f | %(mem).0f |' % r)
    print('\nData volume after test: %.1f MiB · %d events · %d incidents' % (int(du) / 1024, stored(), incidents))
except Exception:
    print(subprocess.run(['docker', 'logs', '--tail', '20', name], capture_output=True, text=True).stderr)
    raise
finally:
    subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
    subprocess.run(['docker', 'volume', 'rm', volume], capture_output=True)
    subprocess.run(['docker', 'network', 'rm', network], capture_output=True)
