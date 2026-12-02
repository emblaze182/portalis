#!/usr/bin/env python3
"""Reads a doorbell's serial log for a while and types console lines at set times.

    PORT=/dev/cu.usbmodemXXXX python3 doorlog.py SECONDS [at_seconds:command ...]

Example: 6 s of log, `status` typed after 2 s (a first line is often garbled,
so `x` goes first):

    PORT=... python3 doorlog.py 6 1:x 2:status

Needs pyserial (it is in the ESP-IDF Python environment after export.sh).
"""
import os
import sys
import time

import serial

port = os.environ.get('PORT')
if not port or len(sys.argv) < 2:
    sys.exit(__doc__)
secs = float(sys.argv[1])
cmds = sorted((float(a.split(':', 1)[0]), a.split(':', 1)[1]) for a in sys.argv[2:])
s = serial.Serial(port, 115200, timeout=0.2)
t0 = time.time()
buf = b''
while time.time() - t0 < secs:
    while cmds and time.time() - t0 >= cmds[0][0]:
        s.write((cmds.pop(0)[1] + '\n').encode())
    buf += s.read(4096)
print(buf.decode('utf-8', 'replace'))
