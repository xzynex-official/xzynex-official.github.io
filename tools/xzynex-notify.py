#!/usr/bin/env python3
"""RC12 signed-publication notification tool, with RC14-compatible validation-only mode."""
import base64, hashlib, json, os, pathlib, re, subprocess, tempfile, time, urllib.parse, urllib.request

def decode(s): return base64.b64decode(s, validate=True)
def b64url(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode('ascii')
def get(url, limit):
    req=urllib.request.Request(url,headers={'Cache-Control':'no-cache','User-Agent':'xZynex-notification-check'})
    with urllib.request.urlopen(req,timeout=20) as r:
        b=r.read(limit+1)
        if len(b)>limit: raise ValueError('Oversized publication')
        return b

def verify(der,payload,sig,pin):
    if not re.fullmatch('[0-9a-f]{64}',pin) or hashlib.sha256(der).hexdigest()!=pin: raise ValueError('Public pin mismatch')
    with tempfile.TemporaryDirectory() as td:
        t=pathlib.Path(td); (t/'public.der').write_bytes(der); (t/'payload').write_bytes(payload); (t/'signature').write_bytes(sig)
        subprocess.run(['openssl','pkey','-pubin','-inform','DER','-in',str(t/'public.der'),'-out',str(t/'public.pem')],check=True,capture_output=True)
        subprocess.run(['openssl','dgst','-sha256','-verify',str(t/'public.pem'),'-signature',str(t/'signature'),str(t/'payload')],check=True,capture_output=True)
    return json.loads(payload)

def check_main(base,der,revision):
    pin=os.environ['ONLINE_PUBLIC_KEY_SHA256']
    def signed(path):
        raw=get(base+path,32768)
        e=json.loads(raw); payload=decode(e['payload'])
        return verify(der,payload,decode(e['signature']),pin),payload
    def digest(b): return hashlib.sha256(b).hexdigest()
    def hash_ok(s): return isinstance(s,str) and re.fullmatch('[0-9a-f]{64}',s)
    p,payload=signed('main/version.json')
    if p.get('format')!='xzynex-main-publication-v1' or type(p.get('revision')) is not int or p['revision']!=revision or not 1<=revision<=2147483647: raise ValueError('Main revision not live')
    root=f'main/v{revision}/'
    archived,archive_payload=signed(root+'manifest.json')
    if archive_payload!=payload: raise ValueError('Main archive differs')
    sha=p['inventory_sha256']
    if not hash_ok(sha): raise ValueError('Invalid inventory digest')
    inventory=get(base+root+f'main-{revision}-{sha}.xzgd',65536)
    if digest(inventory)!=sha or not inventory.startswith(b'XZGD1'): raise ValueError('Main inventory invalid')
    roles=p['roles']
    if not isinstance(roles,dict) or not roles or not set(roles)<= {'free','vip'}: raise ValueError('Invalid roles')
    for role,d in roles.items():
        v=d['version']
        if type(v) is not int or not 1<=v<=revision or type(d['removed']) is not bool or not hash_ok(d['pin']): raise ValueError('Invalid role descriptor')
        m,mp=signed(root+role+'/version.json')
        if digest(mp)!=d['pin'] or m.get('role')!=role or m.get('version')!=v: raise ValueError('Role mismatch')
        if d['removed']:
            if m.get('format')!='xzynex-role-removal-v1': raise ValueError('Invalid removal')
        else:
            sha=m.get('sha256')
            if m.get('format')!='xzynex-role-publication-v2' or not hash_ok(sha): raise ValueError('Invalid role')
            group=get(base+root+role+f'/group-{v}-{sha}.xzgd',8000065)
            if digest(group)!=sha or not group.startswith(b'XZGD1'): raise ValueError('Role bytes invalid')
    print('Signed Main Group and role files verified.')
    
def check_publication(kind,revision):
    if kind=='announcement': return
    if kind in ('configuration','main-configuration'):
        base=os.environ['ONLINE_CONFIG_BASE_URL']
        if base not in ('https://xzynex-official.github.io/configurations/','https://xzynex-official.github.io/xzynex-website/configurations/'): raise ValueError('Invalid configured website')
        pem=get(base+'public-key.pem',8192)
        der=subprocess.run(['openssl','pkey','-pubin','-outform','DER'],input=pem,check=True,capture_output=True).stdout
        if kind=='main-configuration': return check_main(base,der,revision)
        envelope=json.loads(get(base+'version.json',140000));p=verify(der,decode(envelope['payload']),decode(envelope['signature']),os.environ['ONLINE_PUBLIC_KEY_SHA256'])
        if p.get('format')!='xzynex-online-group-v1' or p.get('publication_revision')!=revision or p.get('recipient_sha256') or p.get('access')!='tee-v1' or type(p.get('allow_create_profile')) is not bool or not p.get('wrapped_key'): raise ValueError('Requested public publication not live')
        n=p['version']
        if type(n) is not int or not 0<n<=revision: raise ValueError('Invalid version')
        group=get(base+f'group-{n}.xzgd',8000065)
        if len(group)!=p['size'] or hashlib.sha256(group).hexdigest()!=p['sha256'] or not group.startswith(b'XZGD1'): raise ValueError('Group unavailable or invalid')
    elif kind=='app':
        repo=os.environ['GITHUB_REPOSITORY']
        if repo!='jhan2ny/xzynex-app-updates': raise ValueError('Wrong APK repository')
        envelope=json.loads(get('https://raw.githubusercontent.com/'+repo+'/main/updates/xzynex-update.json',131072))
        if envelope.get('algorithm')!='RS256': raise ValueError('Unknown policy algorithm')
        p=verify(decode(envelope['public_key_b64']),decode(envelope['payload_b64']),decode(envelope['signature_b64']),'bea93e372f9e79d5d8027b156138b48f2de8cee685e78585f9eecc7aff793943')
        if p.get('package_name')!='one.xzynex.dev' or p.get('version_code')!=revision or p.get('simulation') or p.get('signer_sha256','').upper()!='2905FAF0E739191BD84A76EAD8FDB509FB77B680CEF88D5A413F19BF6F1068EE': raise ValueError('Requested signed APK policy not live')
        if not re.fullmatch(r'v?[0-9]+\.[0-9]+\.[0-9]+-rc[0-9]+',p['new_tag']) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*\.apk',p['apk_asset']): raise ValueError('Invalid release')
        expected=f"https://github.com/{repo}/releases/download/{p['new_tag']}/{p['apk_asset']}"
        if p['apk_url']!=expected: raise ValueError('Unexpected APK URL')
        req=urllib.request.Request(expected,method='HEAD',headers={'User-Agent':'xZynex-notification-check'})
        with urllib.request.urlopen(req,timeout=20) as r:
            if r.status!=200 or int(r.headers.get('Content-Length','-1'))!=p['apk_size_bytes']: raise ValueError('APK unavailable')
    else: raise ValueError('Invalid event type')

def post(url,body,content_type,token=None):
    headers={'Content-Type':content_type}
    if token: headers['Authorization']='Bearer '+token
    with urllib.request.urlopen(urllib.request.Request(url,data=body,headers=headers,method='POST'),timeout=25) as response: return json.loads(response.read(65536))

def send(kind,title,message,audience,revision,validate_only=False):
    credentials=json.loads(os.environ['FCM_SERVICE_ACCOUNT_JSON']); project=os.environ['FCM_PROJECT_ID']
    if credentials.get('project_id')!=project or project!='xzynex-d78d7' or credentials.get('type')!='service_account': raise ValueError('Invalid service account project')
    email=credentials['client_email'];now=int(time.time());claims={'iss':email,'scope':'https://www.googleapis.com/auth/firebase.messaging','aud':'https://oauth2.googleapis.com/token','iat':now,'exp':now+600}
    jwt=b64url(b'{"alg":"RS256","typ":"JWT"}')+'.'+b64url(json.dumps(claims,separators=(',',':')).encode())
    with tempfile.TemporaryDirectory() as td:
        key=pathlib.Path(td)/'private.pem'
        fd=os.open(key,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as f: f.write(credentials['private_key'])
        sig=subprocess.run(['openssl','dgst','-sha256','-sign',str(key)],input=jwt.encode(),check=True,capture_output=True).stdout
    token=post('https://oauth2.googleapis.com/token',urllib.parse.urlencode({'grant_type':'urn:ietf:params:oauth:grant-type:jwt-bearer','assertion':jwt+'.'+b64url(sig)}).encode(),'application/x-www-form-urlencoded')['access_token']
    target={'condition':"'xzynex_public_updates' in topics || 'xzynex_test_updates' in topics"} if audience=='everyone' else {'topic':{'all':'xzynex_public_updates','test':'xzynex_test_updates'}[audience]}
    body={'validate_only':validate_only,'message':{**target,'data':{'kind':kind,'title':title,'message':message,'revision':str(revision)},'android':{'priority':'normal','ttl':'3600s'}}}
    result=post('https://fcm.googleapis.com/v1/projects/'+project+'/messages:send',json.dumps(body).encode(),'application/json',token)
    if not result.get('name'):raise ValueError('FCM did not accept request')
    print('FCM authorization validated; no notification delivered.' if validate_only else 'FCM accepted notification; device delivery is not guaranteed.')

def main():
    mode=os.environ.get('VALIDATE_ONLY','false').lower()
    if mode not in ('true','false'): raise ValueError('Invalid validation mode')
    if mode=='true':
        send('announcement','xZynex authorization check','Validation only','test',0,True)
        return
    kind=os.environ['EVENT_KIND'];title=os.environ['EVENT_TITLE'].strip();message=os.environ['EVENT_MESSAGE'].strip();audience=os.environ['EVENT_AUDIENCE'];revision=int(os.environ['EVENT_REVISION'])
    if kind not in ('configuration','main-configuration','app','announcement') or audience not in ('all','test','everyone') or not 1<=len(title)<=100 or not 1<=len(message)<=500 or (kind!='announcement' and revision<1):raise ValueError('Invalid notification inputs')
    if kind in ('configuration','main-configuration') and os.environ['GITHUB_REPOSITORY']!='xzynex-official/xzynex-official.github.io':raise ValueError('Wrong configuration repository')
    deadline=time.monotonic()+240
    while True:
        try:check_publication(kind,revision);break
        except Exception:
            if time.monotonic()>=deadline:raise SystemExit('Requested signed publication not verified; notification not sent.')
            time.sleep(15)
    send('configuration' if kind=='main-configuration' else kind,title,message,audience,revision)
if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('Notification failed; inspect protected workflow settings without exposing credentials.')
