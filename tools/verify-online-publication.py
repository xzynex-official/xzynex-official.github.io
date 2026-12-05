#!/usr/bin/env python3
"""Validate a public configuration directory without credentials or decryption."""
import base64, hashlib, json, pathlib, subprocess, sys, tempfile, os
root=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else 'configurations')
pub=root/'public-key.pem'
if not pub.is_file():raise SystemExit('Missing public-key.pem')
der=subprocess.run(['openssl','pkey','-pubin','-in',str(pub),'-outform','DER'],check=True,capture_output=True).stdout
pin=os.environ.get('ONLINE_PUBLIC_KEY_SHA256','')
if pin and hashlib.sha256(der).hexdigest()!=pin:raise SystemExit('Public key pin mismatch')
if not pin:print('Warning: repository public key is not independently pinned')
def verify(path,kind):
    if path.stat().st_size>140000:raise ValueError('Oversized envelope')
    env=json.loads(path.read_bytes());data=base64.b64decode(env['payload'],validate=True);sig=base64.b64decode(env['signature'],validate=True)
    if len(data)>75000 or len(sig)>3072:raise ValueError('Oversized signed data')
    with tempfile.TemporaryDirectory() as td:
        f=pathlib.Path(td)/'payload';s=pathlib.Path(td)/'sig';f.write_bytes(data);s.write_bytes(sig)
        subprocess.run(['openssl','dgst','-sha256','-verify',str(pub),'-signature',str(s),str(f)],check=True)
    x=json.loads(data)
    if x['format']!=kind:raise ValueError('Incorrect format')
    return x
p=root/'policy.json';v=root/'version.json'
if p.is_file():
    x=verify(p,'xzynex-online-policy-v1')
    if type(x['revision']) is not int or x['revision']<=0 or type(x['allow_create_profile']) is not bool:raise ValueError('Invalid policy')
    print('Legacy policy revision',x['revision'],'verified')
elif not v.is_file() or 'publication_revision' not in verify(v,'xzynex-online-group-v1'):raise SystemExit('Missing initial policy')
def verify_group(v, scope=''):
    x=verify(v,'xzynex-online-group-v1');n=x['version']
    if type(n) is not int or not 0<n<=2147483647:raise ValueError('Invalid version')
    if x.get('recipient_sha256','')!=scope or (scope and x.get('access')!='tee-v1'):raise ValueError('Wrong recipient scope')
    if 'publication_revision' in x:
        if type(x['publication_revision']) is not int or not n<=x['publication_revision']<=2147483647 or type(x['allow_create_profile']) is not bool or x.get('access')!='tee-v1':raise ValueError('Invalid unified policy')
        k=x['wrapped_key'];iv=base64.b64decode(k['iv'],validate=True);data=base64.b64decode(k['data'],validate=True)
        if k['algorithm']!='A256GCM' or len(iv)!=12 or not 32<=len(data)<=272:raise ValueError('Invalid wrapped key')
        print('Publication revision',x['publication_revision'],'verified')
    f=v.parent/f'group-{n}.xzgd'
    if not 65<=f.stat().st_size<=8000065:raise ValueError('Invalid size')
    b=f.read_bytes()
    if not b.startswith(b'XZGD1') or len(b)!=x['size'] or hashlib.sha256(b).hexdigest()!=x['sha256']:raise ValueError('Group hash/size/header mismatch')
    print('Group version',n,'verified (outer encrypted file only)')
if v.exists():verify_group(v)
else:print('No public group; policy-only or targeted setup.')
import re
for directory in sorted((root/'recipients').glob('*')):
    if not directory.is_dir() or not re.fullmatch('[0-9a-f]{64}',directory.name):raise ValueError('Invalid recipient directory')
    verify_group(directory/'version.json',directory.name)
