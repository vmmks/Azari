import asyncio as a
import json
import os
from pathlib import Path
import socket
import tempfile
import sys
import time
import menu
import azari


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        return s.getsockname()[1]


async def test(root):
    host = '127.0.0.1'
    tls, entry, target = port(),port(),port()
    assert len({tls,entry,target}) == 3
    ir,fo,bad = [root/x for x in ('ir','fo','bad')]
    for p in (ir,fo,bad):
        p.mkdir()
        role = 'iran' if p == ir else 'foreign'
        menu.identity(p,role)
        (p/'config.json').write_text(json.dumps(dict(role=role,bind=host,host=host,port=tls,
            service=entry if p == ir else target,pool=8,limit=128)))
    for p in (ir,fo,bad):
        (p/'peer.crt').write_bytes(((fo if p == ir else ir)/'local.crt').read_bytes())

    async def echo(r,w):
        data = await r.read()
        w.write(data[::-1])
        await w.drain()
        w.close()

    async def session(n):
        data = os.urandom(n)
        r,w = await a.open_connection(host,entry)
        w.write(data)
        await w.drain()
        w.write_eof()
        assert await r.read() == data[::-1]
        w.close()

    procs = []
    async def launch(p):
        proc = await a.create_subprocess_exec(sys.executable,'-I',str(Path(__file__).with_name('azari.py')),str(p))
        procs.append(proc)
        await a.sleep(.4)
        assert proc.returncode is None
        return proc

    server = await a.start_server(echo,host,target)
    try:
        iran = await launch(ir)
        try:
            r,w = await a.open_connection(host,tls,ssl=azari.context(bad,False),server_hostname='iran.azari.invalid')
            w.write(b'R')
            assert await a.wait_for(r.read(1),3) == b''
            w.close()
        except OSError:
            pass
        print('PASS untrusted peer rejected')
        foreign = await launch(fo)
        await session(0)
        t = time.monotonic()
        await a.gather(*(session(1024*1024) for _ in range(32)))
        print('PASS 32 concurrent 1 MiB round trips with FIN',round(time.monotonic()-t,3),'seconds')
        iran.terminate()
        await iran.wait()
        await launch(ir)
        await session(4097)
        print('PASS reconnect after Iran restart')
        await a.sleep(11)
        await session(130000)
        print('PASS idle heartbeat interval')
        foreign.terminate()
        await foreign.wait()
        await launch(fo)
        await session(98765)
        print('PASS foreign restart')
    finally:
        server.close()
        for proc in procs:
            if proc.returncode is None:
                proc.terminate()
            await proc.wait()


with tempfile.TemporaryDirectory() as td:
    a.run(a.wait_for(test(Path(td)),50))
