#!/usr/bin/python3 -I
"""Azari management console. The tunnel core and credentials remain independent."""
import base64
import hashlib
import json
import ipaddress
import os
import re
import shutil
import socket
import ssl
import subprocess as sp
import sys
import time
import tempfile
from datetime import datetime, timezone
from pathlib import Path

VERSION = '0.6'
CREDENTIALS = ('config.json','local.crt','local.key','peer.crt')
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


def loopback(value):
    if not isinstance(value, str) or not ipaddress.IPv4Address(value).is_loopback or value in ('127.0.0.0','127.255.255.255'):
        raise ValueError('Local IP must be a loopback IPv4 address (127.x.x.x)')
    return value


def local_ip(c):
    return c.get('local_ip','127.0.0.1') if c.get('role') == 'iran' else '127.0.0.1'


def endpoint(c):
    return f"{local_ip(c)}:{c['service']}" if 'service' in c else '—'


def other_entries(p):
    for name in profiles():
        if ROOT/name != p:
            c = config(ROOT/name)
            if c.get('role') == 'iran':
                yield name,c


def reserved_ports(p, address=None):
    reserved = {}
    for name,c in other_entries(p):
        reserved[c['port']] = name
        if address is None or local_ip(c) == address:
            reserved[c['service']] = name
    return reserved


def next_ip(p):
    taken = {local_ip(c) for _,c in other_entries(p)}
    return next((f'127.10.10.{n}' for n in range(1,255)
                 if f'127.10.10.{n}' not in taken), None)


def available_port(port, address):
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
        try:
            sock.bind((address,port))
            return True
        except OSError:
            return False


def suggested_port(start, reserved, address):
    for port in range(start,65536):
        if port not in reserved and available_port(port,address):
            return port
    raise ValueError('No free port found')


def configure(p):
    old = config(p)
    role = old.get('role') or ask('Choose role: 1 Iran (listen) / 2 Foreign (connect)')
    role = {'1':'iran','2':'foreign'}.get(role,role)
    if role not in ('iran','foreign'):
        raise ValueError('Choose iran or foreign')
    print(style(f'Profile {p.name} | {role.upper()}','1;96'))
    print('Enter keeps the saved value. Each peer pair has its own certificates.')
    host = ''
    ir = role == 'iran'
    if not ir:
        host = ask('Iran IPv4 or hostname',old.get('host') or None)
        if not re.fullmatch('[a-zA-Z0-9.-]+',host):
            raise ValueError('Invalid host')
    reserved = reserved_ports(p) if ir else {}
    if ir:
        default_port = old['port'] if 'port' in old else suggested_port(24443,reserved,'0.0.0.0')
    else:
        default_port = old.get('port',24443)
    port = number('Iran TLS port' if ir else 'Iran TLS port (match remote profile)',default_port,1024,65535)
    if ir:
        if port in reserved:
            raise ValueError(f'Port {port} is reserved by profile {reserved[port]}')
        if old.get('port') != port and not available_port(port,'0.0.0.0'):
            raise ValueError(f'TLS port {port} is already occupied')
        address = loopback(ask('Iran local IP (Xray outbound)',local_ip(old) if old else next_ip(p)))
        local_reserved = reserved_ports(p,address)
        default_service = old['service'] if old else suggested_port(19090,local_reserved | {port:p.name},address)
        service = number('Iran local port (Xray outbound)',default_service,1024,65535)
        if port == service:
            raise ValueError('TLS port and local entry must be distinct')
        if service in local_reserved:
            raise ValueError(f'{address}:{service} conflicts with profile {local_reserved[service]}')
        if (local_ip(old),old.get('service')) != (address,service) and not available_port(service,address):
            raise ValueError(f'Cannot bind {address}:{service}')
    else:
        address = '127.0.0.1'
        service = number('Foreign local target (Xray inbound)',old.get('service',20001),1,65535)
    pool = number('Warm connections (match peer)',old.get('pool',16),1,128)
    limit = number('Session limit',old.get('limit',512),1,8192)
    updated = dict(old,role=role,host=host,port=port,service=service,pool=pool,limit=limit)
    if ir and (not old or 'local_ip' in old or address != local_ip(old)):
        updated['local_ip'] = address
    print('Connection summary:')
    print(f'  {role.upper()} | TLS {port} | {address}:{service} | pool {pool}')
    if not ir:
        print(f'  Connect to {host}:{port}; forward to 127.0.0.1:{service}')
    else:
        print(f'  Foreign connects to TCP {port}; local Xray connects to {address}:{service}')
    if updated == old:
        print('No settings changed.')
        return False
    if ask('Save these settings? (Y/n)','Y').lower() not in ('y','yes'):
        return False
    p.mkdir(mode=0o700,exist_ok=True)
    if not old:
        if (p/'local.key').exists() or (p/'local.crt').exists():
            raise ValueError('Existing identity without configuration; recover it before setup.')
        identity(p,role)
    tmp = p/'new.json'
    tmp.write_text(json.dumps(updated,indent=2)+'\n')
    tmp.chmod(0o600)
    tmp.replace(p/'config.json')
    print(style('Saved successfully.','92'))
    return True


def pairing(p):
    der = ssl.PEM_cert_to_DER_cert((p/'local.crt').read_text())
    print('Local SHA256',hashlib.sha256(der).hexdigest())
    print('Public code to copy to peer\n'+base64.b64encode(der).decode())
    value = ask('Peer public code (Enter to keep existing)')
    if not value:
        return False
    peer = base64.b64decode(value,validate=True)
    if der == peer:
        raise ValueError('Same identity')
    sp.run(['openssl','x509','-inform','DER','-noout','-subject','-dates'],input=peer,check=True)
    print('Peer SHA256',hashlib.sha256(peer).hexdigest())
    if ask('Matches trusted peer fingerprint? Type YES') == 'YES':
        pem = ssl.DER_cert_to_PEM_cert(peer)
        if (p/'peer.crt').exists() and (p/'peer.crt').read_text() == pem:
            print('Peer certificate unchanged.')
            return False
        tmp = p/'new.crt'
        tmp.write_text(pem)
        tmp.replace(p/'peer.crt')
        print(style('Peer certificate saved.','92'))
        return True
    return False


def service_info(unit):
    result = command('systemctl','show',unit,'--no-pager',
        '--property=ActiveState,SubState,UnitFileState,MainPID,MemoryCurrent,InvocationID,ExecMainStartTimestampMonotonic')
    if not result or result.returncode:
        return {}
    return dict(line.split('=',1) for line in result.stdout.splitlines() if '=' in line)



def credential_directory(pid, unit):
    return Path('/proc')/pid/'root'/'run'/'credentials'/unit


def settings_state(p, unit, info):
    """Compare disk files to the exact systemd credential snapshot if readable."""
    if info.get('ActiveState') != 'active':
        return 'inactive'
    pid = info.get('MainPID','')
    if re.fullmatch(r'[1-9][0-9]*',pid):
        loaded = credential_directory(pid,unit)
        try:
            return 'applied' if all((p/f).read_bytes() == (loaded/f).read_bytes() for f in CREDENTIALS) else 'pending'
        except OSError:
            pass
    # Fallback for systems where credential namespace access is denied.
    try:
        start = time.time()-time.monotonic()+int(info['ExecMainStartTimestampMonotonic'])/1_000_000
        if int(info['ExecMainStartTimestampMonotonic']) <= 0:
            return 'unknown'
        return 'pending' if any((p/f).stat().st_mtime > start+0.01 for f in CREDENTIALS) else 'time-current'
    except (OSError,ValueError,KeyError):
        return 'unknown'


def apply(p,unit):
    if not all((p/f).is_file() for f in CREDENTIALS):
        print(style('Pair both certificates before starting (option 6).','93'))
        return False
    for f in ('local.crt','peer.crt'):
        if cert_status(p/f) in ('invalid / expired','missing'):
            raise ValueError(f'Invalid certificate: {f}')
    info = service_info(unit)
    active = info.get('ActiveState') in ('active','activating','reloading')
    if active:
        if ask('Apply now? This restarts ONLY this tunnel and interrupts its sessions (Y/n)','Y').lower() not in ('y','yes'):
            print(style('Saved changes remain pending. Use option 7 to apply.','93'))
            return False
        run('systemctl','restart',unit)
    else:
        if ask('Enable and start this tunnel now? (Y/n)','Y').lower() not in ('y','yes'):
            print('Start deferred. Use option 7 later.')
            return False
        run('systemctl','enable','--now',unit)
    time.sleep(.4)
    status = service_info(unit)
    print('Service:',status.get('ActiveState','unknown'))
    if status.get('ActiveState') != 'active':
        print(style('Service did not report active. Check logs (option 11).','93'))
        return False
    state = settings_state(p,unit,status)
    print(style('Configuration status: '+state.upper(),'92' if state=='applied' else '93'))
    print('Wait for READY channels before testing traffic.')
    return True


def after_change(p,unit):
    if all((p/f).is_file() for f in CREDENTIALS):
        apply(p,unit)
    else:
        print(style('Setup saved. Pair certificates (option 6) to finish.','93'))


def new_tunnel():
    taken = set(profiles())
    n = 1
    while f'tunnel-{n}' in taken:
        n += 1
    name = ask('New unique tunnel name','main' if not taken else f'tunnel-{n}')
    if not NAME.fullmatch(name) or (ROOT/name).exists():
        raise ValueError('Choose an unused lowercase tunnel name')
    p = ROOT/name
    if not configure(p):
        return None
    print('Pairing step: copy this public code to the matching peer. Private key stays here.')
    changed = pairing(p)
    if changed:
        after_change(p,'azari@'+name+'.service')
    else:
        print('Finish pairing later with option 6 on this profile.')
    return name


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
    return sorted(x.name for x in ROOT.iterdir() if x.is_dir() and not x.is_symlink() and NAME.fullmatch(x.name))


def overview():
    print("PROFILE          ROLE      STATE       TLS    LOCAL ENDPOINT          READY / ACTIVE")
    for name in profiles():
        unit = "azari@"+name+".service"
        c = config(ROOT/name)
        info = service_info(unit)
        m = metrics(unit,info)
        print(f"{name:<16} {c.get('role','—'):<9} {info.get('ActiveState','unknown'):<11} "
              f"{c.get('port','—')!s:<6} {endpoint(c):<22} {m.get('ready','—')} / {m.get('active','—')} [{settings_state(ROOT/name,unit,info)}]")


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
        if 'def loopback(' not in (Path(d)/'azari.py').read_text() or 'def next_ip(' not in (Path(d)/'menu.py').read_text():
            raise ValueError('Remote version lacks local IP support. Update cancelled.')
        env = dict(os.environ,AZARI_NO_MENU='1')
        sp.run(['bash',str(Path(d)/'install.sh'),'--menu-only'],check=True,env=env)
    print("Menu updated. Reopening the console; tunnel services unchanged.",flush=True)
    os.execv('/usr/local/sbin/azari',['/usr/local/sbin/azari'])


def choose_profile(action, current):
    names = profiles()
    if not names:
        print('No tunnels yet. Use option 1 to create one.')
        return None
    print(style(action+' | Select tunnel','1;96'))
    for i,name in enumerate(names,1):
        c = config(ROOT/name)
        print(f"  {i}) {name} | {c.get('role','—')} | TLS {c.get('port','—')} | local {endpoint(c)}")
    print('  0) Cancel')
    default = str(names.index(current)+1) if current in names else '0'
    value = ask('Tunnel number or name',default)
    if value == '0':
        return None
    if value.isdigit() and 1 <= int(value) <= len(names):
        return names[int(value)-1]
    if value in names:
        return value
    raise ValueError('Profile not found')


def edit_tunnel(name):
    p = ROOT/name
    unit = 'azari@'+name+'.service'
    if configure(p):
        after_change(p,unit)
    elif settings_state(p,unit,service_info(unit)) == 'pending':
        print(style('Saved configuration still pending. Use option 7 to apply.','93'))


def archive(p,unit):
    if not p.is_dir() or p.is_symlink() or p.parent != ROOT or not NAME.fullmatch(p.name):
        raise ValueError('Profile missing or invalid')
    print(style(f'Delete tunnel: {p.name}','1;91'))
    c = config(p)
    print(f"  {c.get('role','—')} | TLS {c.get('port','—')} | local {endpoint(c)}")
    print('Only this local service will stop. The peer must be managed separately.')
    print('Configuration and certificates will be moved to a private recovery archive.')
    if ask(f'Type DELETE {p.name} to confirm') != f'DELETE {p.name}':
        print('Deletion cancelled.')
        return False
    target = ROOT.parent/'azari-archive'
    target.mkdir(mode=0o700,exist_ok=True)
    if target.is_symlink() or not target.is_dir():
        raise ValueError('Invalid archive directory')
    target.chmod(0o700)
    dest = target/(p.name+'-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ'))
    run('systemctl','disable','--now',unit)
    p.rename(dest)
    print(style('Tunnel removed from active profiles.','92'))
    print('Recovery archive:',dest)
    return True


MENU_GROUPS = (
    ('TUNNEL MANAGEMENT', '96', (
        ('1', 'Install / create tunnel'),
        ('2', 'Edit tunnel'),
        ('3', 'Delete tunnel'),
        ('4', 'All tunnels'),
        ('5', 'Switch profile'),
    )),
    ('SERVICE CONTROL', '92', (
        ('6', 'Pair certificates'),
        ('7', 'Start / restart / apply'),
        ('8', 'Stop / disable'),
    )),
    ('MONITORING', '94', (
        ('9', 'Detailed status'),
        ('10', 'Live traffic'),
        ('11', 'Live logs'),
    )),
    ('MAINTENANCE', '93', (
        ('12', 'Diagnostics'),
        ('13', 'Certificate info'),
        ('14', 'Update menu'),
    )),
)


def print_menu():
    for heading, color, items in MENU_GROUPS:
        print(style('  '+heading,'1;'+color))
        for key, label in items:
            ink = '91' if key in ('3','8') else color
            print('  '+style(f'[{key:>2}]',ink)+'  '+label)
        print()
    print('  [ 0]  Exit')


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
    print(f"  TLS PORT {c.get('port','—')}  /  LOCAL {endpoint(c)}  /  POOL {c.get('pool','—')}")
    print(f"  PEER     {style(cert_status(p/'peer.crt'),'36')}  /  LIMIT {c.get('limit','—')}")
    cfg_state = settings_state(p,unit,info)
    labels = {'pending':'PENDING - APPLY (7)','applied':'APPLIED','time-current':'NO NEWER FILES (timestamp check)','inactive':'SERVICE NOT RUNNING','unknown':'UNVERIFIED'}
    print('  CONFIG   '+style(labels[cfg_state],'92' if cfg_state=='applied' else '93'))
    print(f'  TUNNELS  {len(profiles())} configured')
    print(style(line,'36'))
    if m:
        print(f"  READY {style(str(m['ready']),'92')}   ACTIVE {m['active']}   RATE {m['mbps']:.2f} Mbps")
        print(f"  RTT   {str(m['ping'])+' ms' if m['ping'] is not None else '—'}     (latest service report, ≤35s)")
    else:
        print('  No recent metrics. Start service or wait for a report.')
    print(style(line,'36'))
    print_menu()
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
    names = profiles()
    name = 'main' if not names or 'main' in names else names[0]
    if len(sys.argv)>1:
        if len(sys.argv)!=2 or not NAME.fullmatch(sys.argv[1]) or sys.argv[1] not in names:
            raise SystemExit('Usage: azari [existing-profile] or azari --version')
        name = sys.argv[1]
    while True:
        p = ROOT/name
        unit = 'azari@'+name+'.service'
        try:
            info = banner(p,unit)
            op = ask('Select')
            if op in ('0','q','Q'):
                return
            if op == '5':
                names = profiles()
                for i,profile in enumerate(names,1):
                    print(f"  {i}) {profile}  {config(ROOT/profile).get('role','—')}")
                candidate = ask('Select profile by name or number (or Enter to stay)',name)
                if candidate.isdigit() and 1 <= int(candidate) <= len(names):
                    candidate = names[int(candidate)-1]
                if not NAME.fullmatch(candidate):
                    raise ValueError('Use lowercase letters, numbers, hyphen or underscore')
                if candidate not in names and candidate != name:
                    raise ValueError('Profile not found. Use option 1 to create a tunnel.')
                name = candidate
                continue
            if not op:
                continue
            if op == '1':
                selected = new_tunnel()
                if selected:
                    name = selected
            elif op == '2':
                selected = choose_profile('Edit tunnel',name)
                if selected:
                    name = selected
                    edit_tunnel(name)
            elif op == '3':
                selected = choose_profile('Delete tunnel',name)
                if selected and archive(ROOT/selected,'azari@'+selected+'.service'):
                    if selected == name:
                        names = profiles()
                        name = 'main' if not names or 'main' in names else names[0]
            elif op == '4':
                overview()
            elif op == '6':
                if pairing(p):
                    after_change(p,unit)
            elif op == '7':
                apply(p,unit)
            elif op == '8':
                if ask('Stop and disable this profile? Type YES') != 'YES':
                    continue
                run('systemctl','disable','--now',unit)
            elif op == '9':
                print(json.dumps(config(p),indent=2))
                sp.run(['systemctl','status','--no-pager',unit])
            elif op == '10':
                live(p,unit)
                continue
            elif op == '11':
                print('Ctrl+C returns to menu.')
                sp.run(['journalctl','-fu',unit,'--no-pager'])
                continue
            elif op == '12':
                diagnostics(p,unit)
            elif op == '13':
                for f in ('local.crt','peer.crt'):
                    print('\n'+f,flush=True)
                    sp.run(['openssl','x509','-in',p/f,'-noout','-subject','-dates','-fingerprint','-sha256'])
            elif op == '14':
                update_menu()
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
