#!/usr/bin/env python3
"""Stage 1 check: send UDP datagrams to the doorbell's echo port and verify
every answer, over IPv4 and/or IPv6. Reports loss and round-trip times.

    tools/udp_echo_check.py 192.168.1.50
    tools/udp_echo_check.py fe80::1234:56ff:fe78:9abc%en7 -n 500 -s 1200
"""
import argparse
import os
import socket
import statistics
import time


def run(host, port, count, size, timeout):
    info = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
    family, _, _, _, addr = info
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    rtts, lost, bad = [], 0, 0
    for i in range(count):
        payload = i.to_bytes(4, 'big') + os.urandom(max(0, size - 4))
        t0 = time.perf_counter()
        s.sendto(payload, addr)
        try:
            data, _ = s.recvfrom(65535)
        except socket.timeout:
            lost += 1
            continue
        rtt = (time.perf_counter() - t0) * 1000
        if data != payload:
            bad += 1
        else:
            rtts.append(rtt)
    fam = 'IPv6' if family == socket.AF_INET6 else 'IPv4'
    print(f'{fam} {host} port {port}: sent {count}, ok {len(rtts)}, lost {lost}, wrong {bad}')
    if rtts:
        rtts.sort()
        print(f'  rtt ms: min {rtts[0]:.2f}  median {statistics.median(rtts):.2f}  '
              f'p99 {rtts[int(len(rtts) * 0.99) - 1 if len(rtts) > 1 else 0]:.2f}  max {rtts[-1]:.2f}')
    return lost == 0 and bad == 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('host', nargs='+', help='doorbell address(es); IPv6 link-local needs %%iface')
    ap.add_argument('-p', '--port', type=int, default=17000)
    ap.add_argument('-n', '--count', type=int, default=200)
    ap.add_argument('-s', '--size', type=int, default=200, help='payload bytes')
    ap.add_argument('-t', '--timeout', type=float, default=1.0)
    a = ap.parse_args()
    ok = all([run(h, a.port, a.count, a.size, a.timeout) for h in a.host])
    raise SystemExit(0 if ok else 1)


if __name__ == '__main__':
    main()
