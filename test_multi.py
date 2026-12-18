"""Exercise two simultaneous independent reverse pairs with distinct and shared targets."""
import asyncio as a
import json
import socket
import tempfile
import sys
from pathlib import Path
import menu


def ports(n):
    sockets=[socket.socket() for _ in range(n)]
    try:
        for s in sockets:
            s.bind(('127.0.0.1',0))
        return [s.getsockname()[1] for s in sockets]
    finally:
        for s in sockets:
            s.close()


async def check(shared):
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)
        tls1,tls2,entry1,target1,target2=ports(5)
        entry2=entry1
        pairs=[(tls1,entry1,target1),(tls2,entry2,target1 if shared else target2)]
        server=[]
        procs=[]
        async def echo(r,w,marker):
            try:
                payload=await r.read()
                w.write(marker+payload)
                await w.drain()
            finally:
                w.close()
                await w.wait_closed()
        try:
            for i,target in enumerate(sorted({p[2] for p in pairs})):
                server.append(await a.start_server(lambda r,w,m=str(target).encode()+b':':echo(r,w,m),'127.0.0.1',target))
            for i,(tls,entry,target) in enumerate(pairs):
                ir,fo=[root/f'{role}{i}' for role in ('iran','foreign')]
                for p,role,service in [(ir,'iran',entry),(fo,'foreign',target)]:
                    p.mkdir()
                    menu.identity(p,role)
                    (p/'config.json').write_text(json.dumps(dict(role=role,local_ip=f'127.10.10.{i+1}' if role=='iran' else '127.0.0.1',host='127.0.0.1',bind='127.0.0.1',port=tls,service=service,pool=4,limit=64)))
                for p,peer in [(ir,fo),(fo,ir)]:
                    (p/'peer.crt').write_bytes((peer/'local.crt').read_bytes())
                for p in (ir,fo):
                    proc=await a.create_subprocess_exec(sys.executable,'-I',str(Path(__file__).with_name('azari.py')),str(p))
                    procs.append(proc)
                    await a.sleep(.35)
                    assert proc.returncode is None
            async def session(i,entry,target):
                r,w=await a.open_connection(f'127.10.10.{i+1}',entry)
                try:
                    w.write(b'azari'*12345)
                    await w.drain()
                    w.write_eof()
                    assert await a.wait_for(r.read(),10)==str(target).encode()+b':'+b'azari'*12345
                finally:
                    w.close()
                    await w.wait_closed()
            await a.gather(*(session(i,entry,target) for i,(_,entry,target) in enumerate(pairs) for _ in range(8)))
            print('PASS concurrent pairs with '+('shared' if shared else 'distinct')+' foreign local target')
        finally:
            for s in server:
                s.close()
                await s.wait_closed()
            for p in procs:
                if p.returncode is None:
                    p.terminate()
                await p.wait()


async def main():
    await check(False)
    await check(True)


if __name__=='__main__':
    a.run(a.wait_for(main(),45))
