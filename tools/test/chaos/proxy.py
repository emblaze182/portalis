#!/usr/bin/env python3
"""A bad network between doorbells and the relay.

Runs in the local stack in place of the relay's published port (compose.chaos.yaml):
it takes the doorbells' QUIC datagrams on udp 17443 and passes them to the
relay and back, with faults both ways, set at run time over HTTP:

    GET /set?loss=0.1&delay=80&jitter=30&dup=0.02&reorder=0.05   (any of them)
    GET /clear            no faults
    GET /cut?s=10         nothing passes for 10 s
    GET /rebind           new source ports towards the relay (as a NAT does)
    GET /stats            counters

loss, dup and reorder are probabilities per datagram; delay and jitter in ms.
"""
import asyncio
import json
import random
import socket
import time
import urllib.parse

LISTEN = ("0.0.0.0", 17443)
CONTROL = ("0.0.0.0", 17480)
RELAY_HOST, RELAY_PORT = "comrelay", 17443

faults = {"loss": 0.0, "delay": 0.0, "jitter": 0.0, "dup": 0.0, "reorder": 0.0}
cut_until = 0.0
stats = {"up": 0, "down": 0, "dropped": 0, "duplicated": 0, "reordered": 0, "cut": 0, "rebinds": 0, "clients": 0}
relay_addr = None
loop = None
front = None                      # the transport towards the doorbells
uplinks = {}                      # doorbell address -> its transport towards the relay


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def deliver(send, data):
    """Sends `data` with the faults set now."""
    global stats
    if time.monotonic() < cut_until:
        stats["cut"] += 1
        return
    if random.random() < faults["loss"]:
        stats["dropped"] += 1
        return
    copies = 2 if random.random() < faults["dup"] else 1
    if copies == 2:
        stats["duplicated"] += 1
    for _ in range(copies):
        d = faults["delay"] + random.uniform(-faults["jitter"], faults["jitter"])
        if random.random() < faults["reorder"]:
            d += random.uniform(20, 60)
            stats["reordered"] += 1
        d = max(0.0, d) / 1000.0
        if d == 0:
            send(data)
        else:
            loop.call_later(d, send, data)


class Uplink(asyncio.DatagramProtocol):
    """One doorbell's socket towards the relay."""

    def __init__(self, client):
        self.client = client
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        stats["down"] += 1
        deliver(lambda d: front.sendto(d, self.client), data)


class Front(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        global front
        front = transport

    def datagram_received(self, data, addr):
        stats["up"] += 1
        up = uplinks.get(addr)
        if up is None or up.transport is None or up.transport.is_closing():
            up = Uplink(addr)
            uplinks[addr] = up
            stats["clients"] = len(uplinks)
            loop.create_task(open_uplink(up, data))
            return
        deliver(lambda d: up.transport.sendto(d), data)


async def open_uplink(up, first):
    await loop.create_datagram_endpoint(lambda: up, remote_addr=relay_addr)
    log("new path for", up.client, "via", up.transport.get_extra_info("sockname"))
    deliver(lambda d: up.transport.sendto(d), first)


async def control(reader, writer):
    global cut_until
    line = (await reader.readline()).decode(errors="replace").split()
    while (await reader.readline()) not in (b"\r\n", b"\n", b""):
        pass
    url = urllib.parse.urlparse(line[1] if len(line) > 1 else "/")
    q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
    if url.path == "/set":
        for k, v in q.items():
            if k in faults:
                faults[k] = float(v)
        log("faults", faults)
    elif url.path == "/clear":
        for k in faults:
            faults[k] = 0.0
        cut_until = 0.0
        log("faults cleared")
    elif url.path == "/cut":
        cut_until = time.monotonic() + float(q.get("s", "10"))
        log("cut for", q.get("s", "10"), "s")
    elif url.path == "/rebind":
        for up in list(uplinks.values()):
            if up.transport:
                up.transport.close()
        uplinks.clear()
        stats["rebinds"] += 1
        log("rebind: new source ports towards the relay")
    body = json.dumps({"faults": faults, "cut_left_s": max(0.0, cut_until - time.monotonic()), **stats}).encode()
    writer.write(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
    await writer.drain()
    writer.close()


async def main():
    global loop, relay_addr
    loop = asyncio.get_running_loop()
    relay_addr = (socket.gethostbyname(RELAY_HOST), RELAY_PORT)
    await loop.create_datagram_endpoint(Front, local_addr=LISTEN)
    await asyncio.start_server(control, *CONTROL)
    log("passing udp", LISTEN[1], "to the relay at", relay_addr, "; control on tcp", CONTROL[1])
    await asyncio.Event().wait()


asyncio.run(main())
