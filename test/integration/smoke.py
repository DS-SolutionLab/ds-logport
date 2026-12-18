"""Local Docker integration test. Requires Playwright and Google Chrome."""
import base64, hashlib, hmac, struct
import json, os, secrets, socket, subprocess, time, urllib.request
from playwright.sync_api import sync_playwright, expect

def docker(*args):
    return subprocess.check_output(['docker',*args],text=True).strip()

writer,reader=[secrets.token_hex(32) for _ in range(2)]
os.environ.update(READ_TOKEN=reader,MCP_WRITE_TOKEN=writer)
app=docker('run','-d','--rm','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges','-v','/data',
    '-p','127.0.0.1::8080','-p','127.0.0.1::5514/udp','-p','127.0.0.1::5514/tcp',
    '-e','WEBHOOK_REDACT=1','-e','READ_TOKEN','-e','MCP_WRITE_TOKEN','-e','ALLOW_HTTP_WEBHOOK=1','-e','WEBHOOK_URL=http://127.0.0.1:9101/test',os.getenv('LOGPORT_IMAGE','ds-logport:dev'))
mock=None
try:
    def port(p):
        return int(docker('port',app,p).split(':')[-1])
    base='http://127.0.0.1:'+str(port('8080/tcp'))
    def api(path,token=reader,body=None):
        req=urllib.request.Request(base+path,data=json.dumps(body).encode() if body else None,headers={'Authorization':'Bearer '+token,'Content-Type':'application/json','Accept':'application/json, text/event-stream'})
        return json.load(urllib.request.urlopen(req,timeout=5))
    def rpc(method,params):
        return api('/mcp',writer,dict(jsonrpc='2.0',id=1,method=method,params=params))['result']
    assert 'serverInfo' in rpc('initialize',dict(protocolVersion='2025-06-18',capabilities={},clientInfo=dict(name='test',version='1')))
    assert 'create_rule' in [t['name'] for t in rpc('tools/list',{})['tools']]
    args=dict(name='Link',match='down',cooldown=60)
    created=rpc('tools/call',dict(name='create_rule',arguments=args))['structuredContent']
    assert created['active'] is False
    mock=docker('run','--rm','-d','--network=container:'+app,'python:3.13-alpine','python','-u','-c',"""
import http.server,json
class Mock(http.server.BaseHTTPRequestHandler):
 def do_POST(self):
  data=json.loads(self.rfile.read(int(self.headers['content-length'])))
  assert data['device']=='AP-Test' and data['rule']=='Link'
  assert data['message']=='Link'
  print("Webhook OK")
  self.send_response(204)
  self.end_headers()
http.server.HTTPServer(('127.0.0.1',9101),Mock).serve_forever()
""")
    time.sleep(1)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
        u.sendto(b'<11>Dec 15 05:00:00 AP-Test vpn: down',('127.0.0.1',port('5514/udp')))
    with socket.create_connection(('127.0.0.1',port('5514/tcp'))) as c:
        c.sendall(b'AP-Test down <img src=x onerror=alert()> '+b'x'*500+b'\n')
    time.sleep(2)
    assert api('/api/v1/stats')['total']==2
    assert docker('logs',mock).count('Webhook OK')==0
    print('MCP creates a paused rule; UDP and TCP storage OK')
    with sync_playwright() as pw:
        browser=pw.webkit.launch() if os.getenv('WEBKIT') else pw.chromium.launch(channel='chrome')
        p=browser.new_page(locale='de-DE')
        p.set_default_timeout(5000)
        p.goto(base)
        p.set_viewport_size(dict(width=320,height=810))
        p.wait_for_selector('#enroll')
        assert p.locator('#inviteLabel').is_hidden()
        assert p.locator('#signin').is_hidden()
        p.fill('#enroll [name=name]','tester')
        p.click('#enroll .primary')
        p.wait_for_selector('#qr')
        assert p.evaluate("document.querySelector('#qr').naturalWidth")>0
        assert p.evaluate('document.documentElement.scrollWidth')<=320
        seed=base64.b32decode(p.locator('#seed').text_content())
        digest=hmac.new(seed,struct.pack('>Q',int(time.time())//30-1),hashlib.sha1).digest()
        i=digest[-1]&15
        otp=(int.from_bytes(digest[i:i+4],'big')&0x7fffffff)%1000000
        pw1=secrets.token_hex(12)
        p.fill('#verify [name=password]',pw1)
        p.fill('#verify [name=repeat]',pw1)
        p.fill('#verify [name=code]',f'{otp:06}')
        p.click('#verify .primary')
        p.wait_for_selector('#backup')
        rescue=p.locator('#recovery').text_content()
        p.click('#saved')
        p.wait_for_selector('#items article')
        assert p.locator("#severity").inner_text()=="1 Fehler · 1 RAW"
        assert p.locator("#hours p").count()==24
        p.evaluate("""async id => {
            const current=(await api('rules')).find(rule=>rule.id===id)
            return api('rules/'+id,'PUT',{...current,paused:false})
        }""",created['id'])
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as u:
            u.sendto(b'<14>Dec 15 05:00:00 AP-Test vpn: still down',('127.0.0.1',port('5514/udp')))
        for _ in range(30):
            if docker('logs',mock).count('Webhook OK')==1:
                break
            time.sleep(.1)
        assert docker('logs',mock).count('Webhook OK')==1
        print('Activated MCP rule and webhook OK')
        if os.getenv('PREVIEW'):
            p.set_viewport_size(dict(width=390,height=844))
            p.screenshot(path='/tmp/logport-phone.jpg',quality=78)
        p.set_viewport_size(dict(width=1280,height=900))
        p.locator("#sources button").filter(has_text="AP-Test").click()
        expect(p.locator("#device")).to_have_value("AP-Test")
        if os.getenv("PREVIEW"):
            p.evaluate('window.scrollTo(0,0)')
            p.screenshot(path='/tmp/logport-preview.jpg',quality=78)
        assert not p.locator('#items img').count()
        for w in [320,390,430,1280]:
            p.set_viewport_size(dict(width=w,height=810))
            for tab in ['feed','hosts','config','alerts','members']:
                p.click('#'+tab)
                p.wait_for_selector({'hosts':'#inventory article','config':'#details article','members':'#users article','alerts':'#list article','feed':'#items article'}[tab])
                if tab=='config':
                    expect(p.locator('.settings-sidebar')).to_be_visible()
                    expect(p.locator('#systemHealthBadge')).to_have_text('Bereit')
                    assert p.locator('.settings-card').count()>=6
                assert p.evaluate('document.documentElement.scrollWidth')<=w
            print(w,'OK')
        assert p.locator('#invite').is_visible()
        p.click('#alerts')
        p.wait_for_selector('#history article')
        p.click('#feed')
        p.click('#compact')
        expect(p.locator('#items')).to_have_class('compact')
        p.click('#alerts')
        p.click('#loginRule')
        assert p.is_checked('#newRule [name=quiet]')
        assert p.is_checked('#newRule [name=shared]')
        p.click('#preview')
        expect(p.locator('#result')).to_contain_text('0 Treffer')
        p.click('#cancelRule')
        p.click('#addRule')
        assert not p.is_checked('#newRule [name=quiet]')
        p.fill('#newRule [name=name]','Rule check')
        p.fill('#newRule [name=match]','down')
        p.fill('#newRule [name=threshold]','2')
        p.click('#preview')
        expect(p.locator("#result")).to_contain_text("1 mögliche")
        p.click('#newRule .primary')
        expect(p.locator("#list article")).to_have_count(2)
        p.locator('#list article').last.get_by_text('Pausieren').click()
        p.wait_for_selector('#list button:text("Aktivieren")')
        p.click('#config')
        p.wait_for_selector('#details article')
        p.fill('#settings [name=days]','45')
        p.click('#settings .primary')
        expect(p.locator("#feedback")).to_contain_text("Gespeichert")
        assert 'health-summary' in p.locator('#healthState').get_attribute('class')
        p.click('[data-jump="groupData"]')
        p.reload()
        p.wait_for_selector('#system:not([hidden])')
        expect(p.locator('[data-jump="groupData"]')).to_have_attribute('aria-current','true')
        p.fill('#sessionSettings [name=minutes]','600')
        p.evaluate('refreshSystemStatus()')
        expect(p.locator('#sessionSettings [name=minutes]')).to_have_value('600')
        p.click('#feed')
        p.wait_for_selector('#modal[open]')
        expect(p.locator('#modalTitle')).to_contain_text('Ungespeicherte Änderungen')
        p.click('#modal [value=cancel]')
        expect(p.locator('#system')).to_be_visible()
        expect(p.locator('#sessionSettings [name=minutes]')).to_have_value('600')
        p.click('#feed')
        p.wait_for_selector('#modal[open]')
        p.click('#modal [value=ok]')
        p.wait_for_selector('#live:not([hidden])')
        p.select_option('#sortOrder','oldest')
        expect(p.locator('#more')).to_have_text('Neuere laden')
        p.select_option('#sortOrder','newest')
        expect(p.locator('#more')).to_have_text('Ältere laden')
        p.select_option('#level','3')
        expect(p.locator("#items article")).to_have_count(1)
        expect(p.locator('#activeFilters')).to_contain_text('Schweregrad: Error')
        p.click('#exportMenu > summary')
        with p.expect_download() as save:
            p.click('#json')
        assert len(json.loads(save.value.path().read_text()))==1
        print('Rule preview, pause, settings, source filter and export OK')
        p.click('#hosts')
        p.wait_for_selector('#inventory article')
        p.reload()
        p.wait_for_selector('#devices:not([hidden])')
        expect(p.locator('#hosts')).to_have_attribute('aria-current','page')
        p.click('#feed')
        p.wait_for_selector('#items article')
        p.click('#dashboardToggle')
        expect(p.locator('#dashboardContent')).to_be_hidden()
        p.reload()
        p.wait_for_selector('#items article')
        expect(p.locator('#dashboardContent')).to_be_hidden()
        p.click('#dashboardToggle')
        expect(p.locator('#dashboardContent')).to_be_visible()
        p.click('#clear')
        p.locator('#chart').click(position=dict(x=20,y=50))
        expect(p.locator('#period')).to_have_value('custom')
        p.click('#clear')
        p.wait_for_function("navigator.serviceWorker ? navigator.serviceWorker.ready.then(()=>true) : true")
        p.click('#logout')
        p.wait_for_selector('#signin')
        assert p.locator('#totp').get_attribute('autocomplete')=='one-time-code'
        assert not p.locator('#signin [name=recovery]').count()
        p.click('#forgotLink')
        p.fill('#forgot [name=name]','tester')
        p.fill('#forgot [name=recovery]',rescue)
        digest=hmac.new(seed,struct.pack('>Q',int(time.time())//30),hashlib.sha1).digest()
        i=digest[-1]&15
        otp=(int.from_bytes(digest[i:i+4],'big')&0x7fffffff)%1000000
        p.fill('#forgot [name=code]',f'{otp:06}')
        pw1=secrets.token_hex(14)
        p.fill('#forgot [name=newPassword]',pw1)
        p.fill('#forgot [name=repeat]',pw1)
        assert len(rescue)==64
        p.click('#forgot .primary')
        p.wait_for_selector('#backup')
        assert p.locator('#recovery').text_content()!=rescue
        p.click('#saved')
        p.click('#logout')
        p.wait_for_selector('#signin')
        print('Password recovery OK')
        p.fill('#username','tester')
        p.fill('#password',pw1)
        digest=hmac.new(seed,struct.pack('>Q',int(time.time())//30+1),hashlib.sha1).digest()
        i=digest[-1]&15
        otp=(int.from_bytes(digest[i:i+4],'big')&0x7fffffff)%1000000
        p.click('#signin .primary')
        assert p.locator('#login input:enabled').count()==1
        assert p.evaluate('document.activeElement.id')=='totp'
        p.click('#backToLogin')
        assert not p.input_value('#password')
        p.fill('#password',pw1)
        p.click('#signin .primary')
        p.fill('#totp',f'{otp:06}')
        p.click('#challenge .primary')
        p.wait_for_selector('#members')
        print('TOTP login OK')
        assert 'PolyForm Strict License' in p.request.get(base+'/license').text()
        print('TOTP, account panel, logout, license OK')
        browser.close()
finally:
    if mock:
        docker('rm','-f',mock)
    docker('rm','-f',app)
