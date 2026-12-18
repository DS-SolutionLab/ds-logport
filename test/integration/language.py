"""Checks that texts created by the server appear in English and German in the web UI.

Needs only Docker: the browser part runs in the official Playwright image next to the app.
Usage: python3 test/integration/language.py   (LOGPORT_IMAGE defaults to ds-logport:dev)
Takes about four minutes because device monitoring and self-checks run once per minute.
"""
import os, secrets, subprocess, sys

PLAYWRIGHT = 'mcr.microsoft.com/playwright/python:v1.66.0-noble'
GERMAN = r'[äöüÄÖÜß]|\b(?:Betrieb|Meldungen|Benutzer|Regel|Sicherung|Speicher|behoben|seit|Keine|Wieder|vergeben|SSO-Anmeldung)\b'


def host():
    def docker(*args):
        return subprocess.check_output(['docker', *args], text=True).strip()
    token = secrets.token_hex(32)
    version = PLAYWRIGHT.split(':v')[1].split('-')[0]
    here = os.path.dirname(os.path.abspath(__file__))
    tester = docker('run', '-d', '--rm', '-e', 'MCP_WRITE_TOKEN=' + token, '-v', here + ':/test:ro', PLAYWRIGHT, 'sleep', 'infinity')
    app = None
    try:
        docker('exec', tester, 'pip', 'install', '-q', '--break-system-packages', 'playwright==' + version)
        # A 64 MiB /data triggers the "low disk space" self-check on the first run.
        app = docker('run', '-d', '--rm', '--network=container:' + tester, '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges',
                     '--tmpfs', '/data:size=64m,mode=1777', '-e', 'MCP_WRITE_TOKEN=' + token,
                     '-e', 'ALLOW_HTTP_WEBHOOK=1', '-e', 'WEBHOOK_URL=http://127.0.0.1:9101/hook',
                     os.getenv('LOGPORT_IMAGE', 'ds-logport:dev'))
        code = subprocess.call(['docker', 'exec', tester, 'python3', '-u', '/test/language.py', 'browser'])
        if code:
            print(docker('logs', app), file=sys.stderr)
        return code
    finally:
        for name in [app, tester]:
            if name:
                docker('rm', '-f', name)


def browser():
    import base64, hashlib, hmac, http.server, json, re, socket, struct, threading, time, urllib.request
    from playwright.sync_api import sync_playwright, expect
    base = 'http://127.0.0.1:8080'
    hooks = []

    class Hook(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            hooks.append(json.loads(self.rfile.read(int(self.headers['content-length']))))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass
    threading.Thread(target=http.server.HTTPServer(('127.0.0.1', 9101), Hook).serve_forever, daemon=True).start()

    for _ in range(50):
        try:
            urllib.request.urlopen(base + '/', timeout=1)
            break
        except Exception:
            time.sleep(0.2)

    def syslog(text):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.sendto(text.encode(), ('127.0.0.1', 5514))
    syslog('<11>Dec 15 05:00:00 AP-Test vpn: link down')
    # A TCP frame above the 64 KiB limit is dropped and counted.
    with socket.create_connection(('127.0.0.1', 5514)) as c:
        c.sendall(b'x' * 70000)
    rpc = dict(jsonrpc='2.0', id=1, method='tools/call', params=dict(name='create_rule', arguments=dict(name='Link', match='down', cooldown=60)))
    req = urllib.request.Request(base + '/mcp', data=json.dumps(rpc).encode(), headers={'Authorization': 'Bearer ' + os.environ['MCP_WRITE_TOKEN'], 'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream'})
    urllib.request.urlopen(req, timeout=5).read()

    def otp(seed, step=0):
        digest = hmac.new(seed, struct.pack('>Q', int(time.time()) // 30 + step), hashlib.sha1).digest()
        i = digest[-1] & 15
        return f'{(int.from_bytes(digest[i:i + 4], "big") & 0x7fffffff) % 1000000:06}'

    def text(p, selector):
        return p.locator(selector).inner_text()

    def expect_all(label, shown, wanted, forbidden=None):
        print(f'--- {label} ---\n{shown.strip()}')
        missing = [w for w in wanted if w not in shown]
        assert not missing, f'{label}: missing {missing}'
        if forbidden:
            found = re.findall(forbidden, shown)
            assert not found, f'{label}: German words {found}'

    with sync_playwright() as pw:
        b = pw.chromium.launch()
        p = b.new_context(locale='en-US').new_page()
        p.set_default_timeout(8000)
        p.goto(base)
        p.fill('#enroll [name=name]', 'tester')
        p.click('#enroll .primary')
        p.wait_for_selector('#qr')
        seed = base64.b32decode(p.locator('#seed').text_content())
        password = secrets.token_hex(12)
        p.fill('#verify [name=password]', password)
        p.fill('#verify [name=repeat]', password)
        p.fill('#verify [name=code]', otp(seed, -1))
        p.click('#verify .primary')
        p.wait_for_selector('#backup')
        p.click('#saved')
        p.wait_for_selector('#items article')
        assert p.evaluate("api('watch','POST',{device:'AP-Test',minutes:1})") is True

        p.click('#members')
        p.fill('#invite [name=name]', 'tester')
        p.click('#invite .primary')
        expect(p.locator('#error')).to_have_text(re.compile(r'\S'))
        expect_all('API error (EN)', text(p, '#error'), ['Name already taken'], GERMAN)
        p.evaluate("auth('invite',{name:'anna',role:'reader'}).then(()=>auth('delete',{name:'anna'}))")

        print('Waiting for self-checks and device monitoring …')
        deadline = time.time() + 240
        recovered = False
        while time.time() < deadline:
            rules = [i['rule'] for i in p.evaluate("api('incidents')")]
            if 'Keine Meldungen' in rules and not recovered:
                syslog('<14>Dec 15 05:05:00 AP-Test vpn: link up')
                recovered = True
            if 'Wieder aktiv' in rules and any(r.startswith('Betrieb: Meldungen werden verworfen') for r in rules):
                break
            time.sleep(5)
        print('Stored in the database (German, canonical):', rules)

        def check(lang):
            p.click('#alerts')
            p.wait_for_selector('#rules:not([hidden])')
            p.click('#reloadAlerts')
            p.wait_for_selector('#history article')
            wanted = {'en': ['Operations: Low disk space · ', 'Operations: Messages are being dropped · 1 since start, e.g. unknown sender or overload', 'No messages', 'Active again'],
                      'de': ['Betrieb: Wenig Speicherplatz · Noch ', 'Betrieb: Meldungen werden verworfen · 1 seit Start, z. B. unbekannter Absender oder Überlast', 'Keine Meldungen', 'Wieder aktiv']}[lang]
            history = '\n'.join(p.locator('#history article b').all_inner_texts())
            expect_all(f'Alert history ({lang})', history, wanted, GERMAN if lang == 'en' else None)
            p.click('#config')
            p.wait_for_selector('#opsProblems li')
            p.wait_for_selector('#auditList p')
            wanted = {'en': ['Low disk space · ', ' GiB free · since ', 'Messages are being dropped · 1 since start, e.g. unknown sender or overload'],
                      'de': ['Wenig Speicherplatz · Noch ', 'Meldungen werden verworfen · 1 seit Start, z. B. unbekannter Absender oder Überlast']}[lang]
            expect_all(f'Operations problems ({lang})', text(p, '#opsProblems'), wanted, GERMAN if lang == 'en' else None)
            assert re.search({'en': r'· \d+\.\d GiB free', 'de': r'· Noch \d+,\d GiB frei'}[lang], text(p, '#opsProblems')), 'decimal separator'
            wanted = {'en': ['MCP · Rule #1 “Link” created (paused)', 'tester · User invited: anna (Read-only)', 'tester · User deleted: anna'],
                      'de': ['MCP · Regel #1 „Link“ angelegt (pausiert)', 'tester · Benutzer eingeladen: anna (Lesezugriff)', 'tester · Benutzer gelöscht: anna']}[lang]
            audit = '\n'.join(l for l in text(p, '#auditList').splitlines() if re.search(r'Rule|Regel|anna', l))
            expect_all(f'Audit log ({lang})', audit, wanted, GERMAN if lang == 'en' else None)

        check('en')
        p.evaluate("setLanguage('de')")
        p.wait_for_selector('#system:not([hidden])')
        check('de')

        sso = {'en': {'unapproved&sub=abc123': 'This SSO identity has not been approved yet. An administrator can approve it under “Single sign-on (OIDC)”. Subject (sub): abc123',
                      'failed&detail=invalid_client': 'SSO sign-in failed (invalid_client). Check client ID, client secret and redirect URL at the provider.'},
               'de': {'unapproved&sub=abc123': 'Diese SSO-Identität ist noch nicht freigegeben. Ein Administrator kann sie unter „Single Sign-on (OIDC)“ freigeben. Subject (sub): abc123',
                      'failed&detail=invalid_client': 'SSO-Anmeldung fehlgeschlagen (invalid_client). Client-ID, Client-Secret und Rücksprungadresse beim Anbieter prüfen.'}}
        p.click('#logout')
        p.wait_for_selector('#signin')
        for lang in ['de', 'en']:
            p.evaluate(f"localStorage.setItem('lang','{lang}')")
            for query, wanted in sso[lang].items():
                p.goto(base + '/?sso=' + query)
                expect(p.locator('#error')).to_have_text(re.compile(r'\S'))
                expect_all(f'SSO error on sign-in ({lang})', text(p, '#error'), [wanted])
                assert p.evaluate('location.search') == ''
        b.close()

    rules = sorted({h['rule'] for h in hooks})
    print('Webhook rule names (notification language en, chosen by the first admin):', rules)
    assert 'No messages' in rules and 'Active again' in rules and 'Operations: Messages are being dropped' in rules
    assert not [r for r in rules if re.search(GERMAN, r)]
    print('Language check OK')


if __name__ == '__main__':
    sys.exit(browser() if sys.argv[1:] == ['browser'] else host())
