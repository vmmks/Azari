#!/usr/bin/python3 -I
import base64
import hashlib
import json
import os
import re
import ssl
import subprocess as sp
from pathlib import Path


def identity(path, role):
    name = role + '.azari.invalid'
    purpose = 'serverAuth' if role == 'iran' else 'clientAuth'
    sp.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
            '-nodes','-days','365','-subj','/CN='+name,'-addext','subjectAltName=DNS:'+name,
            '-addext','basicConstraints=critical,CA:FALSE','-addext','keyUsage=critical,digitalSignature',
            '-addext','extendedKeyUsage='+purpose,'-keyout',path/'local.key','-out',path/'local.crt'],check=True)


def number(label, default, low, high):
    n = int(input(f'{label} [{default}] › ') or default)
    if not low <= n <= high:
        raise ValueError(f'Range {low}–{high}')
    return n


def configure(p):
    cfg = p/'config.json'
    old = json.loads(cfg.read_text()) if cfg.exists() else {}
    role = old.get('role') or input('Role [iran/foreign] › ').strip()
    if role not in ('iran','foreign'):
        raise ValueError('Invalid role')
    host = ''
    if role == 'foreign':
        host = input('Iran IPv4 or hostname › ').strip()
        if not re.fullmatch('[a-zA-Z0-9.-]+',host):
            raise ValueError('Invalid host')
    port = number('Iran TLS port', old.get('port',24443),1024,65535)
    ir = role == 'iran'
    service = number('Iran local entry' if ir else 'Foreign local target',
                     old.get('service',19090 if ir else 20001),1024 if ir else 1,65535)
    if ir and port == service:
        raise ValueError('Choose distinct ports')
    pool = number('Warm connections',old.get('pool',16),1,128)
    limit = number('Session limit',old.get('limit',512),1,8192)
    p.mkdir(exist_ok=True)
    if not cfg.exists():
        identity(p,role)
    tmp = p/'new.json'
    tmp.write_text(json.dumps(dict(role=role,host=host,port=port,service=service,pool=pool,limit=limit),indent=2))
    tmp.replace(cfg)
    print('Saved. Use 3 to apply after pairing.')


def pairing(p):
    der = ssl.PEM_cert_to_DER_cert((p/'local.crt').read_text())
    print('Local SHA256',hashlib.sha256(der).hexdigest())
    print('Public code to copy to peer\n'+base64.b64encode(der).decode())
    value = input('Peer public code [Enter to skip] › ').strip()
    if not value:
        return
    peer = base64.b64decode(value,validate=True)
    if der == peer:
        raise ValueError('Same identity')
    sp.run(['openssl','x509','-inform','DER','-noout','-subject','-dates'],input=peer,check=True)
    print('Peer SHA256',hashlib.sha256(peer).hexdigest())
    if input('Matches trusted peer fingerprint? Type YES › ') == 'YES':
        tmp = p/'new.crt'
        tmp.write_text(ssl.DER_cert_to_PEM_cert(peer))
        tmp.replace(p/'peer.crt')


def main():
    if os.getuid():
        raise SystemExit('Run sudo azari')
    os.umask(0o077)
    root = Path('/etc/azari')
    while True:
        print('\033[1;36m\n  A Z A R I    /    REVERSE TCP    •    TLS 1.3    /    0.1\033[0m')
        print('  Profiles   ', '  '.join(sorted(x.name for x in root.iterdir() if x.is_dir())))
        name = input('  Profile [main] / q quit › ').strip() or 'main'
        if name == 'q':
            return
        if not re.fullmatch('[a-z][a-z0-9_-]{0,30}',name):
            continue
        p = root/name
        unit = 'azari@'+name+'.service'
        while True:
            print('\033[36m  ── '+name+' ──────────────────────────────────────────\033[0m')
            print('  1  Setup / tune     2  Pair keys     3  Enable / restart')
            print('  4  Status / stats   5  Live logs     6  Stop / disable')
            print('  7  Certificates     0  Profiles      q  Quit')
            op = input('  › ').strip()
            try:
                if op == 'q':
                    return
                if op == '0':
                    break
                if op == '1':
                    configure(p)
                elif op == '2':
                    pairing(p)
                elif op == '3':
                    for f in ('config.json','local.crt','local.key','peer.crt'):
                        if not (p/f).exists():
                            raise ValueError('Missing '+f)
                    sp.run(['systemctl','enable',unit],check=True)
                    sp.run(['systemctl','restart',unit],check=True)
                elif op == '4':
                    print((p/'config.json').read_text())
                    sp.run(['systemctl','status','--no-pager',unit])
                elif op == '5':
                    sp.run(['journalctl','-fu',unit])
                elif op == '6':
                    sp.run(['systemctl','disable','--now',unit],check=True)
                elif op == '7':
                    for f in ('local.crt','peer.crt'):
                        sp.run(['openssl','x509','-in',p/f,'-noout','-subject','-dates','-fingerprint','-sha256'])
            except (ValueError,OSError,sp.CalledProcessError) as err:
                print('Error',err)
            except KeyboardInterrupt:
                print()


if __name__ == '__main__':
    main()
