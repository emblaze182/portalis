#!/bin/sh
# Builds the firmware of one setup for the internet server and puts the
# signed image where fw-send.sh takes it: local/server/fw/<setup>/<version>.bin.
#
#   . <esp-idf>/export.sh
#   tools/server/fw-build.sh <setup>            p4-nano or p4-eth
#
# The server's addresses come from local/server/sdkconfig.defaults (-D
# SITE=server); the build has its own directory and sdkconfig, apart from the
# builds for the local network. The version is version.txt: a number is never
# used twice on a relay, so raise it before building again after a send.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$here/../..
[ $# -eq 1 ] || { sed -n '2,12p' "$0"; exit 1; }
setup=$1
[ -f "$root/boards/$setup/sdkconfig.defaults" ] || { echo "unknown setup: $setup"; exit 1; }
version=$(tr -d ' \r\n' < "$root/version.txt")
out=$root/local/server/fw/$setup/$version.bin
[ ! -f "$out" ] || { echo "$out is there already: raise version.txt for another build"; exit 1; }
cd "$root"
idf.py -B "build-$setup-server" -D "BOARD=$setup" -D SITE=server build
mkdir -p "$(dirname "$out")"
cp "build-$setup-server/portalis.bin" "$out"
echo "written $out"
