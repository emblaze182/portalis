#!/bin/sh
# The Mac's own clock for the bench's time client: chrony in the Docker VM
# (tools/timeclient) asks it once a second through host.docker.internal.
# Docker Desktop sets the VM's clock from the Mac about once a minute,
# which marks the VM's kernel unsynchronised; chrony's next update, within
# a second, marks it synchronised again, so the relays tell their time.
# Loopback only: nothing on the network sees it.
#   tools/timeclient/mac.sh &
here=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-17123} BIND=127.0.0.1 exec python3 -u "$here/../ntp_server.py"
