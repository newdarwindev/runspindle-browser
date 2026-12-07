import contextlib
import hashlib
import http.server
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

sys.path.insert(0, '/source')
from browser_runtime.pinchtab_native import PinchTabNative, _TransientNavigation

if os.geteuid() == 0:
    raise RuntimeError('unprivileged native probe required')
interfaces = {line.split(':', 1)[0].strip()
              for line in Path('/proc/self/net/dev').read_text().splitlines()
              if ':' in line}
if interfaces != {'lo'}:
    raise RuntimeError('loopback-only native probe required')
if hashlib.sha256(Path('/test-deps/pinchtab').read_bytes()).hexdigest() != \
        '9e11d16cb43c9ee52dd496529f96f745ab585fb43d8962aa54af2c938fbfd842':
    raise RuntimeError('PinchTab executable pin changed')

base = Path('/evidence')
home = base / 'home'
home.mkdir()
os.environ['HOME'] = str(home)
os.environ['PINCHTAB_CONFIG'] = str(base / 'config.json')
token = 'synthetic-native-conformance-token'

cfg = base / 'openssl.cnf'
cfg.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=127.0.0.1\n[ext]\nbasicConstraints=critical,CA:TRUE\nsubjectAltName=IP:127.0.0.1\nkeyUsage=critical,digitalSignature,keyCertSign\n')
cert, key = base/'cert.pem', base/'key.pem'
subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes',
                '-days','1','-config',str(cfg),'-keyout',str(key),'-out',str(cert)],
               check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
nss = home/'.pki'/'nssdb'
nss.mkdir(parents=True)
subprocess.run(['/test-deps/certutil','-N','--empty-password','-d','sql:'+str(nss)],
               check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=5)
subprocess.run(['/test-deps/certutil','-A','-d','sql:'+str(nss),'-n','native-fixture',
                '-t','C,,','-i',str(cert)],check=True,stdout=subprocess.DEVNULL,
               stderr=subprocess.DEVNULL,timeout=5)

class Site(http.server.BaseHTTPRequestHandler):
    submissions = 0
    def log_message(self,*_): pass
    def send(self,status,body=b'',location=None):
        self.send_response(status)
        self.send_header('Content-Length',str(len(body)))
        self.send_header('Content-Type','text/html')
        if location: self.send_header('Location',location)
        self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path=='/':
            self.send(200,b'<html><body><form action="/submit" method="post"><button type="submit">Submit fixture</button></form></body></html>')
        elif self.path=='/confirmation': self.send(200,b'<html><body>Confirmed</body></html>')
        elif self.path=='/ledger': self.send(200,str(type(self).submissions).encode())
        else: self.send(404)
    def do_POST(self):
        if self.path=='/submit':
            type(self).submissions += 1
            self.send(303,location='/confirmation')
        else: self.send(404)

site = http.server.ThreadingHTTPServer(('127.0.0.1',0),Site)
context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert,key)
site.socket=context.wrap_socket(site.socket,server_side=True)
thread=threading.Thread(target=site.serve_forever,daemon=True)
thread.start()
origin=f'https://127.0.0.1:{site.server_port}'
config={
 'configVersion':'0.8.0',
 'server':{'port':'9867','bind':'127.0.0.1','token':token,'stateDir':str(base/'state')},
 'browser':{'binary':'/usr/lib/chromium/chromium'},
 'instanceDefaults':{'mode':'headless'},
}
Path(os.environ['PINCHTAB_CONFIG']).write_text(json.dumps(config))
server_log=(base/'pinchtab-server.log').open('xb')
server=subprocess.Popen(['/test-deps/pinchtab','server','--bind','127.0.0.1','--port','9867'],
                        env=os.environ.copy(),stdout=server_log,stderr=subprocess.STDOUT,
                        start_new_session=True)
qualified=False

def api(path, method='GET', body=None):
    raw=None if body is None else json.dumps(body).encode()
    req=urllib.request.Request('http://127.0.0.1:9867'+path,data=raw,method=method,
        headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
    with urllib.request.urlopen(req,timeout=3) as resp:
        return json.loads(resp.read(1<<20))

try:
    end=time.monotonic()+10
    while True:
        try:
            health=api('/health')
            break
        except (urllib.error.URLError,TimeoutError):
            if time.monotonic()>end: raise
            time.sleep(.1)
    if health.get('status') != 'ok':
        raise RuntimeError('PinchTab server did not report healthy')
    profile=api('/profiles',method='POST',body={'name':'native-fixture'})
    instance=api('/instances/start',method='POST',body={'profileId':profile['id'],'mode':'headless'})
    end=time.monotonic()+45
    while True:
        current=api('/instances/'+instance['id'])
        if current.get('status')=='running': break
        if current.get('status')=='error' or time.monotonic()>end:
            req=urllib.request.Request('http://127.0.0.1:9867/instances/'+instance['id']+'/logs',
                headers={'Authorization':'Bearer '+token})
            try:
                with urllib.request.urlopen(req,timeout=2) as response:
                    (base/'instance.log').write_bytes(response.read(1<<20))
            except urllib.error.URLError:
                pass
            raise RuntimeError('instance did not become running: '+str(current.get('status')))
        time.sleep(.5)
    tab=api('/instances/'+instance['id']+'/tabs/open',method='POST',body={'url':origin})
    tab_id=tab['tabId']
    client=PinchTabNative(host='127.0.0.1',port=9867,token=token,
       instance_id=instance['id'],profile_id=profile['id'],tab_id=tab_id,
       expected_origin=origin)
    wire_actions=[]
    original_json=client._json
    def capture_action(*args,**kwargs):
        result=original_json(*args,**kwargs)
        if args[0]=='POST': wire_actions.append(result)
        return result
    client._json=capture_action
    observed=client.observe()
    snapshot=api('/tabs/'+tab_id+'/snapshot')
    buttons=[n for n in snapshot['nodes'] if n.get('role')=='button' and n.get('name')=='Submit fixture']
    if observed.url != origin+'/' or len(buttons) != 1:
        raise RuntimeError('bound native button observation unavailable')
    ref=buttons[0]['ref']
    after=client.action(kind='click',ref=ref,input_scope=lambda:contextlib.nullcontext(True))
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
    end=time.monotonic()+3
    while True:
        with opener.open(origin+'/ledger',timeout=2) as response:
            ledger=response.read().decode()
        if ledger=='1' and after.url==origin+'/confirmation': break
        if time.monotonic()>end: break
        time.sleep(.05)
        try:
            after=client.observe()
        except _TransientNavigation:
            # The fresh tab inventory and snapshot can straddle navigation.
            # This is read-only; the action is never replayed.
            pass
    if (after.url != origin+'/confirmation' or ledger != '1'
            or Site.submissions != 1 or len(wire_actions) != 1
            or wire_actions[0].get('success') is not True):
        raise RuntimeError('independent native fixture readback disagrees: '+json.dumps({
            'after_url':after.url, 'expected_url':origin+'/confirmation',
            'ledger':ledger, 'submissions':Site.submissions,
            'action_count':len(wire_actions),
            'action_success':wire_actions[0].get('success') if wire_actions else None,
        },sort_keys=True))
    qualified=True
finally:
    if server.poll() is None:
        os.killpg(server.pid,signal.SIGTERM)
        try: server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(server.pid,signal.SIGKILL); server.wait(timeout=3)
    server_log.close()
    site.shutdown(); site.server_close(); thread.join(timeout=3)
    if qualified and server.poll() == 0 and not thread.is_alive():
        receipt={
            'schema':'runspindle.browser.pinchtab-native-probe.v1',
            'status':'transport_and_fixture_readback_passed',
            'source_head':os.environ.get('REVIEWED_HEAD'),
            'pinchtab_source':'a62662027f233444c579c29fbe42ad90df0d5bc7',
            'pinchtab_sha256':hashlib.sha256(Path('/test-deps/pinchtab').read_bytes()).hexdigest(),
            'chromium_sha256':hashlib.sha256(Path('/usr/lib/chromium/chromium').read_bytes()).hexdigest(),
            'certutil_sha256':hashlib.sha256(Path('/test-deps/certutil').read_bytes()).hexdigest(),
            'bwrap_sha256':hashlib.sha256(Path('/usr/bin/bwrap').read_bytes()).hexdigest(),
            'adapter_sha256':hashlib.sha256(Path('/source/browser_runtime/pinchtab_native.py').read_bytes()).hexdigest(),
            'probe_sha256':hashlib.sha256(Path('/probe.py').read_bytes()).hexdigest(),
            'instance_id':instance['id'], 'tab_id':tab_id,
            'origin':origin, 'after_url':after.url,
            'submission_count':Site.submissions,
            'action_count':len(wire_actions),
            'server_exit':server.poll(), 'site_thread_stopped':True,
            'server_log':'pinchtab-server.log',
            'scope':'native transport and independent synthetic fixture readback only',
        }
        (base/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'qualified':qualified,'server_exit':server.poll(),
                      'site_thread_stopped':not thread.is_alive(),
                      'evidence':str(base)},sort_keys=True),flush=True)
