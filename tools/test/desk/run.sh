#!/bin/sh
# Runs one headless desk test against the local stack (tools/docker), inside
# the web relay's network so the page is at http://localhost:8080.
#   BELL=<serial> ./run.sh dead-ring.mjs
set -e
cd "$(dirname "$0")"
[ -n "$1" ] || { echo "usage: BELL=<serial> $0 <test>.mjs"; exit 1; }
# DESK_NET: another network than the web relay's own (the chaos tests: the
# stack's network, with DESK_URL=https://webrelay:8443).
docker run --rm --network "${DESK_NET:-container:portalis-webrelay-1}" -e DESK_URL \
  -e BELL -e DESK_PW -e TEST -e WATCH_S -e NOMIC -e SEED -e ROUNDS -e OPS -e DEBUG -e DESKLOG --name desk-test -v "$PWD":/t \
  mcr.microsoft.com/playwright:v1.49.0-jammy \
  sh -c 'cd /t && { [ -d node_modules ] || npm install --no-audit --no-fund playwright@1.49.0 >/dev/null; } && node "$0"' "$1"
