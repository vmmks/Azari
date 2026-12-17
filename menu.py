#!/usr/bin/python3 -I
"""Azari management console. The tunnel core and credentials remain independent."""
import base64
import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess as sp
import sys
import time
import tempfile
from datetime import datetime, timezone
from pathlib import Path

VERSION = '0.2'
ROOT = Path('/etc/azari')
COLOR = sys.stdout.isatty() and not os.getenv('NO_COLOR') and os.getenv('TERM') != 'dumb'
NAME = re.compile(r'[a-z][a-z0-9_-]{0,30}\Z')
METRICS = re.compile(r'\bready=(\d+) active=(\d+) sum_Mbps=(\d+(?:\.\d+)?)')


def style(s, code):
    return f'\033[{code}m{s}\033[0m' if COLOR else s


def command(*args):
    try:
        return sp.run(args, capture_output=True, text=True, timeout=8)
    except (OSError, sp.TimeoutExpired):
        return None


def run(*args):
    sp.run(args, check=True)


def clear():
    if COLOR:
        print('\033[2J\033[H', end='')


def pause():
    input('\nPress Enter to return...')


def ask(label, default=None):
    return input(f'{label}' + (f' [{default}]' if default is not None else '') + ' > ').strip() or default or ''


def number(label, default, low, high):
    n = int(ask(label, default))
    if not low <= n <= high:
        raise ValueError(f'{label}: expected {low}–{high}')
    return n


def identity(path, role):
    name = role + '.azari.invalid'
    purpose = 'serverAuth' if role == 'iran' else 'clientAuth'
    sp.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
            '-nodes','-days','365','-subj','/CN='+name,'-addext','subjectAltName=DNS:'+name,
            '-addext','basicConstraints=critical,CA:FALSE','-addext','keyUsage=critical,digitalSignature',
            '-addext','extendedKeyUsage='+purpose,'-keyout',path/'local.key','-out',path/'local.crt'],check=True)


def config(p):
    file = p/'config.json'
    return json.loads(file.read_text()) if file.exists() else {}


def configure(p):
    old = config(p)
    role = old.get('role') or ask('Role (1 Iran / 2 Foreign)')
    role = {'1':'iran','2':'foreign'}.get(role,role)
    if role not in ('iran','foreign'):
        raise ValueError('Choose iran or foreign')
    host = ''
    if role == 'foreign':
        host = ask('Iran IPv4 or hostname',old.get('host') or None)
        if not re.fullmatch('[a-zA-Z0-9.-]+',host):
            raise ValueError('Invalid host')
    port = number('Iran TLS port',old.get('port',24443),1024,65535)
    ir = role == 'iran'
    service = number('Iran local entry' if ir else 'Foreign local target',
                     old.get('service',19090 if ir else 20001),1024 if ir else 1,65535)
    if ir and port == service:
        raise ValueError('Choose distinct ports')
    pool = number('Warm connections',old.get('pool',16),1,128)
    limit = number('Session limit',old.get('limit',512),1,8192)
    p.mkdir(mode=0o700,exist_ok=True)
    if not old:
        if (p/'local.key').exists() or (p/'local.crt').exists():
            raise ValueError('Existing identity without configuration; recover it before setup.')
        identity(p,role)
    updated = dict(old,role=role,host=host,port=port,service=service,pool=pool,limit=limit)
    tmp = p/'new.json'
    tmp.write_text(json.dumps(updated,indent=2)+'\n')
    tmp.chmod(0o600)
    tmp.replace(p/'config.json')
    print(style('Saved successfully. Apply with option 3 after pairing.','92'))


def pairing(p):
    der = ssl.PEM_cert_to_DER_cert((p/'local.crt').read_text())
    print('Local SHA256',hashlib.sha256(der).hexdigest())
    print('Public code to copy to peer\n'+base64.b64encode(der).decode())
    value = ask('Peer public code (Enter to keep existing)')
    if not value:
        return
    peer = base64.b64decode(value,validate=True)
    if der == peer:
        raise ValueError('Same identity')
    sp.run(['openssl','x509','-inform','DER','-noout','-subject','-dates'],input=peer,check=True)
    print('Peer SHA256',hashlib.sha256(peer).hexdigest())
    if ask('Matches trusted peer fingerprint? Type YES') == 'YES':
        tmp = p/'new.crt'
        tmp.write_text(ssl.DER_cert_to_PEM_cert(peer))
        tmp.replace(p/'peer.crt')
        print(style('Peer certificate saved. Apply with option 3.','92'))


def service_info(unit):
    result = command('systemctl','show',unit,'--no-pager',
        '--property=ActiveState,SubState,UnitFileState,MainPID,MemoryCurrent,InvocationID')
    if not result or result.returncode:
        return {}
    return dict(line.split('=',1) for line in result.stdout.splitlines() if '=' in line)


def parse_metrics(lines):
    for line in reversed(lines.splitlines()):
        m = METRICS.search(line)
        if m:
            ping = re.search(r"['\"]ping_ms['\"]:\s*(\d+)",line)
            return dict(ready=int(m[1]),active=int(m[2]),mbps=float(m[3]),
                        ping=int(ping[1]) if ping else None)
    return {}


def metrics(unit, info):
    iid = info.get('InvocationID','')
    if info.get('ActiveState') != 'active' or not re.fullmatch('[0-9a-f]{32}',iid):
        return {}
    result = command('journalctl','-u',unit,'_SYSTEMD_INVOCATION_ID='+iid,
                     '--since=-35sec','-n','40','--no-pager','-o','cat')
    return parse_metrics(result.stdout) if result and result.returncode == 0 else {}


def cert_status(path):
    if not path.is_file():
        return 'missing'
    result = command('openssl','x509','-in',str(path),'-checkend','0','-noout')
    if not result or result.returncode:
        return 'invalid / expired'
    result = command('openssl','x509','-in',str(path),'-checkend','604800','-noout')
    return 'expires within 7d' if not result or result.returncode else 'valid date'


def logo():
    glyphs = [
        [" ██  ","█  █ ","████ ","█  █ ","█  █ "],
        ["████ ","   █ ","  █  "," █   ","████ "],
        [" ██  ","█  █ ","████ ","█  █ ","█  █ "],
        ["███  ","█  █ ","███  ","█ █  ","█  █ "],
        ["████ "," ██  "," ██  "," ██  ","████ "],
    ]
    inks = ["1;96","1;94","1;95","1;92","1;93"]
    for row in range(5):
        print("  "+" ".join(style(glyph[row],ink) for glyph,ink in zip(glyphs,inks)))


def profiles():
    return sorted(x.name for x in ROOT.iterdir() if x.is_dir() and NAME.fullmatch(x.name))


def overview():
    print("PROFILE          ROLE      SERVICE     READY / ACTIVE")
    for name in profiles():
        unit = "azari@"+name+".service"
        c = config(ROOT/name)
        info = service_info(unit)
        m = metrics(unit,info)
        print(f"{name:<16} {c.get('role','—'):<9} {info.get('ActiveState','unknown'):<11} "
              f"{m.get('ready','—')} / {m.get('active','—')}")


def live(p,unit):
    print("Live traffic | Ctrl+C returns to menu",flush=True)
    try:
        while True:
            info = service_info(unit)
            m = metrics(unit,info)
            now = datetime.now().strftime("%H:%M:%S")
            if m:
                print(f"{now}  ready {m['ready']:>3}  active {m['active']:>4}  "
                      f"{m['mbps']:>9.2f} Mbps  RTT {m['ping'] if m['ping'] is not None else '—'} ms",flush=True)
            else:
                print(f"{now}  {info.get('ActiveState','unknown')} | no recent report",flush=True)
            time.sleep(10)
    except KeyboardInterrupt:
        print()


def update_menu():
    if ask('Download latest management console from vmmks/Azari? Type YES') != 'YES':
        return
    with tempfile.TemporaryDirectory(prefix='azari-update-') as d:
        run('git','clone','--depth','1','--branch','main','https://github.com/vmmks/Azari.git',d)
        env = dict(os.environ,AZARI_NO_MENU='1')
        sp.run(['bash',str(Path(d)/'install.sh'),'--menu-only'],check=True,env=env)
    print("Menu updated. Reopening the console; tunnel services unchanged.",flush=True)
    os.execv('/usr/local/sbin/azari',['/usr/local/sbin/azari'])


def archive(p,unit):
    if not p.is_dir():
        raise ValueError('Profile missing')
    if ask(f'Stop and archive {p.name}? Type YES') != 'YES':
        return
    run('systemctl','disable','--now',unit)
    target = ROOT.parent/'azari-archive'
    target.mkdir(mode=0o700,exist_ok=True)
    dest = target/(p.name+'-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ'))
    p.rename(dest)
    print('Archived configuration and certificates at',dest)


def banner(p, unit):
    clear()
    c = config(p)
    info = service_info(unit)
    m = metrics(unit, info)
    width = max(36,min(70,shutil.get_terminal_size((70,20)).columns-1))
    line = '─'*width
    print(style(line,'36'))
    logo()
    print(style(f'  AZARI  /  MANAGEMENT CONSOLE {VERSION}','1;36'))
    print('  REVERSE TCP  •  TLS 1.3  •  mutual authentication')
    print(style(line,'36'))
    state = info.get('ActiveState','unknown')
    print(f"  PROFILE  {p.name:<14} ROLE  {c.get('role','not set').upper()}")
    print(f"  SERVICE  {style(state.upper(),'92' if state=='active' else '93')}  /  AUTOSTART {info.get('UnitFileState','unknown')}")
    print(f"  TLS PORT {c.get('port','—')}  /  LOCAL {c.get('service','—')}  /  POOL {c.get('pool','—')}")
    print(f"  PEER     {style(cert_status(p/'peer.crt'),'36')}  /  LIMIT {c.get('limit','—')}")
    print(style(line,'36'))
    if m:
        print(f"  READY {style(str(m['ready']),'92')}   ACTIVE {m['active']}   RATE {m['mbps']:.2f} Mbps")
        print(f"  RTT   {str(m['ping'])+' ms' if m['ping'] is not None else '—'}     (latest service report, ≤35s)")
    else:
        print('  No recent metrics. Start service or wait for a report.')
    print(style(line,'36'))
    print('  [1] Setup / edit       [2] Pair certificates')
    print('  [3] Start / apply      [4] Refresh / detailed status')
    print('  [5] Live logs          [6] Stop / disable')
    print('  [7] Certificate info   [8] Diagnostics')
    print('  [9] Live traffic       [10] All tunnels')
    print('  [11] Update menu       [12] Archive profile')
    print('  [0] Switch / new       [q] Exit')
    print(style(line,'36'))
    return info


def diagnostics(p,unit):
    c = config(p)
    print('Configuration:',c or 'missing')
    print('Local certificate:',cert_status(p/'local.crt'))
    print('Peer certificate:',cert_status(p/'peer.crt'))
    print('Private key present:',(p/'local.key').is_file())
    print('\nRelevant TCP listeners on this server:')
    result = command('ss','-lntp')
    if result and result.returncode == 0:
        ports = {str(c.get(k)) for k in ('port','service')}
        lines = [l for l in result.stdout.splitlines()
                 if any(re.search(r':'+re.escape(port)+r'\s',l) for port in ports)]
        print('\n'.join(lines) or 'No matching listener')
    else:
        print('ss unavailable')
    sp.run(['journalctl','-u',unit,'-n','20','--no-pager'])


def main():
    if len(sys.argv)>1 and sys.argv[1] in ('--version','-V'):
        print('Azari management console '+VERSION)
        return
    if os.getuid():
        raise SystemExit('Run sudo azari')
    os.umask(0o077)
    ROOT.mkdir(mode=0o700,exist_ok=True)
    name = 'main'
    while True:
        p = ROOT/name
        unit = 'azari@'+name+'.service'
        try:
            info = banner(p,unit)
            op = ask('Select')
            if op in ('q','Q'):
                return
            if op == '0':
                print('Profiles:', ', '.join(profiles()) or '(none)')
                candidate = ask('Profile (existing or new)',name)
                if not NAME.fullmatch(candidate):
                    raise ValueError('Use lowercase letters, numbers, hyphen or underscore')
                name = candidate
                continue
            if not op:
                continue
            if op == '1':
                configure(p)
            elif op == '2':
                pairing(p)
            elif op == '3':
                for f in ('config.json','local.crt','local.key','peer.crt'):
                    if not (p/f).is_file():
                        raise ValueError('Missing '+f)
                if info.get('ActiveState') == 'active':
                    if ask('Restart interrupts active sessions. Type YES') != 'YES':
                        continue
                    run('systemctl','restart',unit)
                else:
                    run('systemctl','enable','--now',unit)
                print(style('Service command completed. Check readiness above.','92'))
            elif op == '4':
                print(json.dumps(config(p),indent=2))
                sp.run(['systemctl','status','--no-pager',unit])
            elif op == '5':
                print('Ctrl+C returns to menu.')
                sp.run(['journalctl','-fu',unit,'--no-pager'])
                continue
            elif op == '6':
                if ask('Stop and disable this profile? Type YES') != 'YES':
                    continue
                run('systemctl','disable','--now',unit)
            elif op == '7':
                for f in ('local.crt','peer.crt'):
                    print('\n'+f,flush=True)
                    sp.run(['openssl','x509','-in',p/f,'-noout','-subject','-dates','-fingerprint','-sha256'])
            elif op == '8':
                diagnostics(p,unit)
            elif op == '9':
                live(p,unit)
                continue
            elif op == '10':
                overview()
            elif op == '11':
                update_menu()
            elif op == '12':
                archive(p,unit)
            else:
                raise ValueError('Unknown option')
            pause()
        except EOFError:
            return
        except KeyboardInterrupt:
            print()
        except (ValueError,OSError,sp.CalledProcessError) as err:
            print(style('Error: '+str(err),'91'))
            try:
                pause()
            except EOFError:
                return
            except KeyboardInterrupt:
                pass


if __name__ == '__main__':
    main()
