#!/bin/sh
# Fuzz tests of what the doorbell reads from the network: certificates
# (x509), the TLS handshake (tls), QUIC packets (quic, with the NAT probe's pong), MoQT messages
# (moq) and a director's answer (director). Built from the firmware's own sources with libFuzzer and the
# address and undefined-behaviour sanitizers, in a Docker container.
#
#   tools/test/fuzz/run.sh [SECONDS] [TARGET...]   default: 300 s each, all five
#   tools/test/fuzz/run.sh 0                       replay seeds and findings only
#
# Work folder: build-fuzz/ (corpora kept between runs). A finding lands in
# build-fuzz/found/<target>/; once fixed, copy it to tools/test/fuzz/found/
# <target>/, where every run replays it.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
secs=${1:-300}
[ $# -gt 0 ] && shift
targets=${*:-x509 tls quic moq director}
docker build -q -t portalis-fuzz "$here" >/dev/null
mkdir -p "$root/build-fuzz"
exec docker run --rm -v "$root:/src:ro" -v "$root/build-fuzz:/out" portalis-fuzz \
    sh /src/tools/test/fuzz/inner.sh "$secs" $targets
