#!/usr/bin/env python3
"""A bad network between doorbells and the relay.

Runs in the local stack in place of the relay's published port (compose.chaos.yaml):
it takes the doorbells' QUIC datagrams on udp 17443 and passes them to the
relay and back, with faults both ways, set at run time over HTTP:

    GET /set?loss=0.1&delay=80&jitter=30&dup=0.02&reorder=0.05&nat=47   (any of them)
    GET /clear            no faults
    GET /cut?s=10         nothing passes for 10 s
    GET /rebind           new source ports towards the relay (as a NAT does)
    GET /stats            counters

loss, dup and reorder are probabilities per datagram; delay and jitter in ms.
nat: as a NAT that forgets a mapping after that many seconds without a
datagram either way (0 = never): what the relay sends to a forgotten one is
lost, and the doorbell's next datagram goes out from a new source port;
with natport=1 from the same one again, as most home NATs do, so the relay
sees no new address.

Udp 17446 passes to the same relay, as a second address of it would: a
doorbell can learn its NAT's timeout there (the NAT probe) while its session
runs on 17443.
"""
import asyncio
import json
import random
import socket
import time
import urllib.parse

LISTEN = [("0.0.0.0", 17443), ("0.0.0.0", 17446)]
CONTROL = ("0.0.0.0", 17480)
RELAY_HOST, RELAY_PORT = "comrelay", 17443

faults = {"loss": 0.0, "delay": 0.0, "jitter": 0.0, "dup": 0.0, "reorder": 0.0, "nat": 0.0, "natport": 0.0}
cut_until = 0.0
stats = {"up": 0, "down": 0, "dropped": 0, "duplicated": 0, "reordered": 0, "cut": 0, "rebinds": 0, "clients": 0,
         "nat_forgot": 0, "nat_lost": 0}
relay_addr = None
loop = None
uplinks = {}                      # (our port, doorbell address) -> its transport towards the relay
ports = {}                        # the same -> the source port of its last, forgotten mapping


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
    """One doorbell's socket towards the relay: the NAT's mapping."""

    def __init__(self, key, front):
        self.key = key
        self.client = key[1]
        self.front = front
        self.transport = None
        self.last = time.monotonic()

    def connection_made(self, transport):
        self.transport = transport

    def forgotten(self):
        return faults["nat"] > 0 and time.monotonic() - self.last > faults["nat"]

    def forget(self):
        stats["nat_forgot"] += 1
        log("NAT forgot", self.client, "via", self.transport.get_extra_info("sockname") if self.transport else None,
            "after %.1f s" % (time.monotonic() - self.last))
        if self.transport:
            ports[self.key] = self.transport.get_extra_info("sockname")[1]
            self.transport.close()
        if uplinks.get(self.key) is self:
            del uplinks[self.key]

    def datagram_received(self, data, addr):
        stats["down"] += 1
        if self.forgotten():
            stats["nat_lost"] += 1
            self.forget()
            return
        self.last = time.monotonic()
        deliver(lambda d: self.front.sendto(d, self.client), data)


class Front(asyncio.DatagramProtocol):
    def __init__(self, port):
        self.port = port
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        stats["up"] += 1
        key = (self.port, addr)
        up = uplinks.get(key)
        if up is not None and up.transport is not None and up.forgotten():
            up.forget()
            up = None
        if up is None or up.transport is None or up.transport.is_closing():
            up = Uplink(key, self.transport)
            uplinks[key] = up
            stats["clients"] = len(uplinks)
            loop.create_task(open_uplink(up, data))
            return
        up.last = time.monotonic()
        deliver(lambda d: up.transport.sendto(d), data)


async def open_uplink(up, first):
    port = ports.get(up.key) if faults["natport"] else None
    for _ in range(5 if port else 0):              # its old port, once the old socket is closed
        try:
            await loop.create_datagram_endpoint(lambda: up, local_addr=("0.0.0.0", port), remote_addr=relay_addr)
            break
        except OSError:
            await asyncio.sleep(0.05)
    else:
        await loop.create_datagram_endpoint(lambda: up, remote_addr=relay_addr)
    log("new path for", up.client, "on", up.key[0], "via", up.transport.get_extra_info("sockname"))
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
    for host, port in LISTEN:
        await loop.create_datagram_endpoint(lambda port=port: Front(port), local_addr=(host, port))
    await asyncio.start_server(control, *CONTROL)
    log("passing udp", ", ".join(str(p) for _, p in LISTEN), "to the relay at", relay_addr,
        "; control on tcp", CONTROL[1])
    await asyncio.Event().wait()


asyncio.run(main())
