"""Azari 0.6 | One mutually authenticated reverse TLS channel per TCP session."""
import asyncio as a
import collections
import json
import ipaddress
import logging
import random
import socket
import ssl
import struct
import sys
import time
from pathlib import Path

log = logging.info
block = 65536
stats = collections.Counter()
tasks = set()


def start(coro):
    task = a.create_task(coro)
    tasks.add(task)
    task.add_done_callback(tasks.discard)
    return task


def context(root, server):
    mode = ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
    ctx = ssl.SSLContext(mode)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    ctx.load_verify_locations(cafile=str(root / 'peer.crt'))
    ctx.load_cert_chain(root / 'local.crt', root / 'local.key')
    if server:
        ctx.num_tickets = 0
    return ctx


def tune(w):
    s = w.get_extra_info('socket')
    for level, key, value in [
        (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
        (socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 30),
        (socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10),
        (socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3),
        (socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT, 60000),
    ]:
        s.setsockopt(level, key, value)


async def close(w):
    if w:
        w.close()
        try:
            await a.wait_for(w.wait_closed(), 3)
        except (OSError, TimeoutError, RuntimeError):
            w.transport.abort()


async def send(w, data):
    w.write(data)
    await a.wait_for(w.drain(), 60)


async def bridge(tls, app):
    # A zero length frame carries FIN in one direction only.
    async def upload():
        while True:
            data = await app[0].read(block)
            await send(tls[1], struct.pack('!I', len(data)) + data)
            stats['tx'] += len(data)
            if not data:
                return

    async def download():
        while True:
            size, = struct.unpack('!I', await tls[0].readexactly(4))
            if size > block:
                raise ValueError('frame size')
            if not size:
                app[1].write_eof()
                return
            await send(app[1], await tls[0].readexactly(size))
            stats['rx'] += size

    stats['active'] += 1
    stats['opened'] += 1
    try:
        async with a.TaskGroup() as group:
            group.create_task(upload())
            group.create_task(download())
    except ExceptionGroup as err:
        stats['broken'] += 1
        logging.debug('%s', err.exceptions[0])
    finally:
        stats['active'] -= 1
        await a.gather(close(app[1]), close(tls[1]))


async def expect(r, byte, timeout=10):
    if await a.wait_for(r.readexactly(1), timeout) != byte:
        raise ValueError('unexpected command')


async def iran(c, ctx):
    pending = a.Queue(maxsize=c['limit'])
    slots = a.Semaphore(c['limit'])
    health = set()

    async def local(r, w):
        if slots.locked():
            stats['refused'] += 1
            w.close()
            return
        async with slots:
            ticket = a.get_running_loop().create_future()
            try:
                pending.put_nowait(ticket)
                channel = await a.wait_for(ticket, 12)
                await bridge(channel, (r, w))
            except (TimeoutError, a.QueueFull, ConnectionError):
                stats['refused'] += 1
                await close(w)

    async def remote(r, w):
        if len(health) >= c['pool'] * 2 + 8:
            w.close()
            return
        health.add(w)
        writer = w
        ticket = None
        try:
            tune(w)
            await expect(r, b'R')
            while True:
                stats['ready'] += 1
                try:
                    ticket = await a.wait_for(pending.get(), 10)
                    pending.task_done()
                except TimeoutError:
                    t = time.monotonic()
                    await send(w, b'P')
                    await expect(r, b'p')
                    stats['ping_ms'] = round((time.monotonic()-t)*1000)
                    continue
                finally:
                    stats['ready'] -= 1
                if ticket.done():
                    continue
                if r.at_eof() or r.exception() or w.is_closing():
                    pending.put_nowait(ticket)
                    return
                await send(w, b'O')
                await expect(r, b'K')
                if not ticket.done():
                    ticket.set_result((r, w))
                    w = None
                return
        except (OSError, EOFError, ValueError):
            stats['lost'] += 1
            if ticket is not None and not ticket.done():
                ticket.set_exception(ConnectionError())
        finally:
            health.discard(writer)
            await close(w)

    listener = await a.start_server(remote, c.get('bind','0.0.0.0'), c['port'], ssl=ctx,
                                    ssl_handshake_timeout=7, backlog=512)
    proxy = await a.start_server(local, c['local_ip'], c['service'], backlog=512)
    async with listener, proxy:
        await a.gather(listener.serve_forever(), proxy.serve_forever())


async def foreign(c, ctx):
    slots = a.Semaphore(c['limit'])

    async def run(channel, app):
        try:
            await bridge(channel, app)
        finally:
            slots.release()

    async def worker(i):
        delay = 1
        while True:
            w = appw = None
            try:
                async with a.timeout(12):
                    r, w = await a.open_connection(c['host'], c['port'], ssl=ctx,
                                                   server_hostname='iran.azari.invalid')
                tune(w)
                await send(w, b'R')
                while True:
                    stats['ready'] += 1
                    try:
                        op = await a.wait_for(r.readexactly(1), 35)
                    finally:
                        stats['ready'] -= 1
                    if op == b'O':
                        break
                    if op != b'P':
                        raise ValueError('command')
                    await send(w, b'p')
                    delay = 1
                if slots.locked():
                    raise ConnectionError('capacity')
                await slots.acquire()
                try:
                    appr, appw = await a.wait_for(
                        a.open_connection('127.0.0.1', c['service']), 5)
                    await send(w, b'K')
                    start(run((r, w), (appr, appw)))
                    w = appw = None
                    delay = 1
                except BaseException:
                    slots.release()
                    raise
            except (OSError, EOFError, ValueError) as err:
                stats['lost'] += 1
                if i == 0:
                    logging.warning('retry: %s', err)
                await a.gather(close(w), close(appw))
                await a.sleep(random.uniform(delay/2, delay))
                delay = min(30, delay*2)

    await a.gather(*(worker(i) for i in range(c['pool'])))


async def report():
    before = 0
    stamp = time.monotonic()
    while True:
        await a.sleep(10)
        now = time.monotonic()
        total = stats['tx'] + stats['rx']
        log('ready=%d active=%d sum_Mbps=%.2f counters=%s', stats['ready'],
            stats['active'], (total-before)*8e-6/(now-stamp), dict(stats))
        stamp, before = now, total


def loopback(value):
    if not isinstance(value, str) or not ipaddress.IPv4Address(value).is_loopback or value in ('127.0.0.0','127.255.255.255'):
        raise ValueError('Local IP must be a loopback IPv4 address (127.x.x.x)')
    return value


async def main(root):
    c = json.loads((root / 'config.json').read_text())
    for name, lo, hi in [('pool', 1, 128), ('limit', 1, 8192),
                         ('port', 1024, 65535), ('service', 1, 65535)]:
        if not lo <= c[name] <= hi:
            raise ValueError(name)
    if c['role'] not in ('iran', 'foreign'):
        raise ValueError('role')
    server = c['role'] == 'iran'
    if server and (c['port'] == c['service'] or c['service'] < 1024):
        raise ValueError('local port')
    if server:
        c['local_ip'] = loopback(c.get('local_ip','127.0.0.1'))
        log('Iran local entry %s:%d', c['local_ip'], c['service'])
    ctx = context(root, server)
    log('Azari 0.6 | %s | TLS 1.3 | pool=%d', c['role'], c['pool'])
    await a.gather(report(), (iran if server else foreign)(c, ctx))


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(message)s')
    a.run(main(Path(sys.argv[1])))
