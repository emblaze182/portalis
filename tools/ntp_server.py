#!/usr/bin/env python3
"""Minimal SNTP server (RFC 4330) for the doorbell, so its clock is set
within a moment of getting an address instead of waiting on the public
pool. Answers every client request with this host's clock, stratum 2.
Runs in local Docker (tools/docker/compose.yaml); Docker Desktop keeps the
container's clock in step with the computer's. Run natively on the Mac
(tools/timeclient/mac.sh) it gives the bench's time client the Mac's own
clock; BIND=127.0.0.1 keeps it off the network there."""
import os
import socket
import struct
import time

PORT = int(os.environ.get('PORT', '123'))
BIND = os.environ.get('BIND', '::')
NTP_EPOCH = 2208988800          # seconds from 1900 to 1970


def ntp_time(t):
    sec = int(t) + NTP_EPOCH
    frac = int((t - int(t)) * (1 << 32)) & 0xFFFFFFFF
    return sec, frac


def main():
    if ':' in BIND:
        # IPv6 and IPv4 on one socket, for doorbells on IPv6 only networks.
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((BIND, PORT))
    print(f'SNTP on udp {BIND} {PORT}', flush=True)
    count = 0
    while True:
        data, peer = s.recvfrom(512)
        received = time.time()
        if len(data) < 48 or (data[0] & 0x07) != 3:      # mode 3: client
            continue
        version = (data[0] >> 3) & 0x07
        origin = data[40:48]                               # client's transmit time
        rs, rf = ntp_time(received)
        ts, tf = ntp_time(time.time())
        reply = struct.pack(
            '!BBbbII4sII8sIIII',
            (0 << 6) | (version << 3) | 4,                 # no leap warning, server
            2, 6, -20,                                     # stratum, poll, precision
            0, 0, b'LOCL',                                 # root delay, dispersion, ref id
            rs, rf,                                        # reference time
            origin,
            rs, rf,                                        # receive time
            ts, tf)                                        # transmit time
        s.sendto(reply, peer)
        count += 1
        if count <= 5 or count % 100 == 0:
            print(f'answered {count} requests, last from {peer[0]}', flush=True)


if __name__ == '__main__':
    main()
