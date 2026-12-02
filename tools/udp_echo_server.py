#!/usr/bin/env python3
"""UDP echo server for the Stage 1 test: answers every datagram with the same
bytes, on IPv4 and IPv6. Runs in local Docker (tools/docker/compose.yaml)."""
import os
import selectors
import socket
import time

PORT = int(os.environ.get('PORT', '17001'))


def main():
    sel = selectors.DefaultSelector()
    socks = []
    for family, addr in ((socket.AF_INET, '0.0.0.0'), (socket.AF_INET6, '::')):
        try:
            s = socket.socket(family, socket.SOCK_DGRAM)
            if family == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.bind((addr, PORT))
            s.setblocking(False)
            sel.register(s, selectors.EVENT_READ)
            socks.append(s)
            print(f'listening on [{addr}]:{PORT}', flush=True)
        except OSError as e:
            print(f'cannot listen on [{addr}]:{PORT}: {e}', flush=True)

    count, peers, last = 0, set(), time.monotonic()
    while True:
        for key, _ in sel.select(timeout=1.0):
            data, peer = key.fileobj.recvfrom(65535)
            key.fileobj.sendto(data, peer)
            count += 1
            if peer[0] not in peers:
                peers.add(peer[0])
                print(f'new peer {peer[0]} port {peer[1]}', flush=True)
        if time.monotonic() - last > 30:
            last = time.monotonic()
            print(f'echoed {count} datagrams', flush=True)


if __name__ == '__main__':
    main()
