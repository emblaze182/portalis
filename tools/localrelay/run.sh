#!/bin/sh
# The "local" relay between the doorbells and the core relay, as on a
# gateway, natively on this computer so that it
# answers the doorbells' discovery multicast on the LAN.
#
#   tools/localrelay/run.sh [interface]      (default en0)
#
# Doorbells find it by themselves and connect to it; it links up to the
# core relay in local Docker (udp 17443). Its certificate (local/gwrelay/,
# made by devtest: `gw.relay.relay-net`) comes from the test issuer. When
# its link up breaks and it finds no other route in 5 s, it tells its
# doorbells REACH "cut off" (tools/localrelay/cut.sh to try it).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$here/../..
dir=$root/local/gwrelay
iface=${1:-en0}
# Taken from devtest at every start: it renews them when it starts.
mkdir -p "$dir"
docker run --rm -v portalis_devtest-data:/d -v "$dir":/o alpine \
    sh -c 'cp /d/gwrelay.der /d/gwrelay.key.der /d/issuer.der /o/'
chmod 600 "$dir/gwrelay.key.der"
v4=$(ipconfig getifaddr "$iface")
index=$(python3 -c "import socket,sys; print(socket.if_nametoindex(sys.argv[1]))" "$iface")
echo "local relay gw on udp 17446, discovery on $iface ($v4, %$index), up to 127.0.0.1:17443"
exec "$root/build-localrelay/moqt-relay" \
    --listen "[::]:17446" --network relay-net \
    --cert "$dir/gwrelay.der" --key "$dir/gwrelay.key.der" \
    --device-issuer "$dir/issuer.der" \
    --name gw --idle 30 --stats 60 \
    --rules "$root/tools/docker/rules.txt" \
    --cache "fw/**" \
    --upstream "127.0.0.1:17443" --upstream-trust "$dir/issuer.der" \
    --upstream-name test.core-relay.relay-net \
    --discovery "$v4" --discovery "%$index"
