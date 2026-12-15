"""End-to-end backup and restore test in Docker. Needs only Python and Docker.

Sets up the first admin account through the API, stores events and a log group,
creates a backup, changes data, restores the backup and checks that the
container restarts with the old state and the account still decrypts.
"""
import base64, hashlib, hmac, json, os, secrets, socket, struct, subprocess, time, urllib.error, urllib.request

image = os.getenv('LOGPORT_IMAGE', 'ds-logport:dev')
name = 'logport-restore-' + secrets.token_hex(4)
volume = name + '-data'


def docker(*args):
    return subprocess.check_output(['docker', *args], text=True).strip()


def totp(secret, offset=0):
    counter = int(time.time() // 30) + offset
    digest = hmac.new(base64.b32decode(secret), struct.pack('>Q', counter), hashlib.sha1).digest()
    o = digest[-1] & 15
    return '%06d' % ((struct.unpack('>I', digest[o:o + 4])[0] & 0x7fffffff) % 1000000)


def ports():
    return int(docker('port', name, '8080/tcp').split(':')[-1]), int(docker('port', name, '5514/udp').split(':')[-1])


cookie = ''


def call(path, body=None, method=None, status=200):
    global cookie
    base = 'http://127.0.0.1:%d' % ports()[0]
    req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None, method=method,
                                 headers={'Content-Type': 'application/json', 'Origin': base, 'Cookie': cookie})
    try:
        res = urllib.request.urlopen(req, timeout=10)
    except urllib.error.HTTPError as err:
        res = err
    for header in res.headers.get_all('Set-Cookie') or []:
        if header.startswith('logport_session='):
            cookie = header.split(';')[0]
    text = res.read().decode()
    assert res.status == status, (path, res.status, text)
    return json.loads(text) if text.strip().startswith(('{', '[')) else text


def wait_ready(timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if urllib.request.urlopen('http://127.0.0.1:%d/' % ports()[0], timeout=2).status == 200:
                return
        except Exception:
            pass
        time.sleep(1)
    raise SystemExit('LogPort did not become ready:\n' + subprocess.run(['docker', 'logs', name], capture_output=True, text=True).stderr)


def send(text):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(('<14>1 2026-01-01T00:00:00Z AP-Restore app - - - ' + text).encode(), ('127.0.0.1', ports()[1]))


def count(query):
    return len(call('/api/v1/events?q=' + query + '&limit=100'))


def wait_count(query, expected):
    for _ in range(20):
        if count(query) == expected:
            return
        time.sleep(0.5)
    raise AssertionError((query, count(query), expected))


docker('volume', 'create', volume)
try:
    docker('run', '-d', '--name', name, '--restart', 'unless-stopped', '--read-only', '--cap-drop=ALL',
           '--security-opt=no-new-privileges', '-v', volume + ':/data', '-p', '127.0.0.1::8080', '-p', '127.0.0.1::5514/udp', image)
    wait_ready()
    password = secrets.token_urlsafe(18)
    begin = call('/api/v1/auth/begin', {'name': 'admin'})
    call('/api/v1/auth/finish', {'name': 'admin', 'password': password, 'ticket': begin['ticket'], 'code': totp(begin['secret'])})
    assert cookie, 'no session cookie after setup'

    for i in range(5):
        send('before-backup %d' % i)
    wait_count('before-backup', 5)
    call('/api/v1/groups', {'label': 'Restore-Test', 'color': 'teal'})
    backup = call('/api/v1/backups', method='POST', status=201)['name']

    for i in range(3):
        send('after-backup %d' % i)
    wait_count('after-backup', 3)
    group = next(g for g in call('/api/v1/groups') if g['label'] == 'Restore-Test')
    call('/api/v1/groups/' + group['key'], method='DELETE')

    restarts = int(docker('inspect', '-f', '{{.RestartCount}}', name))
    call('/api/v1/backups/restore', {'name': backup}, status=202)
    for _ in range(60):
        if int(docker('inspect', '-f', '{{.RestartCount}}', name)) > restarts:
            break
        time.sleep(1)
    else:
        raise AssertionError('container did not restart after restore')
    wait_ready()

    assert count('before-backup') == 5, 'events from before the backup missing'
    assert count('after-backup') == 0, 'events after the backup still present'
    assert any(g['label'] == 'Restore-Test' for g in call('/api/v1/groups')), 'log group not restored'
    assert backup in [b['name'] for b in call('/api/v1/backups')], 'backup list lost'

    time.sleep(31 - time.time() % 30)
    cookie = ''
    call('/api/v1/auth/login', {'name': 'admin', 'password': password, 'code': totp(begin['secret'])})
    assert count('before-backup') == 5, 'login after restore failed'
    logs = subprocess.run(['docker', 'logs', name], capture_output=True, text=True)
    assert 'restore failed' not in logs.stdout + logs.stderr, logs.stderr
    print('Restore OK: backup', backup, '· container restarted · events, group and account restored')
finally:
    subprocess.run(['docker', 'rm', '-f', name], capture_output=True)
    subprocess.run(['docker', 'volume', 'rm', volume], capture_output=True)
