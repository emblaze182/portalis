#!/bin/sh
# Updates the demo server in one go: builds the package (pack.sh), copies it,
# installs it (install.sh keeps the password, the certificates and the
# firmware files) and checks the result.
#
#   tools/server/deploy.sh [--yes] [--force] [--no-pack]
#     --yes      do not ask before the server is touched
#     --force    also while a call runs (the relay restarts: the call breaks)
#     --no-pack  send local/server/com-server.tar.gz as it is
#
# The server: local/server/host (see remote.sh). The package holds the test
# issuer's private key; it goes only to that server.
set -eu
. "$(dirname "$0")/remote.sh"
YES=0; FORCE=0; PACK=1
for a in "$@"; do
    case $a in
        --yes) YES=1 ;; --force) FORCE=1 ;; --no-pack) PACK=0 ;;
        *) echo "usage: $0 [--yes] [--force] [--no-pack]"; exit 1 ;;
    esac
done
page_local=$(grep -o 'desk page [0-9a-z-]*' "$root/tools/webrelay/web/app.js" | head -n 1)
page_remote=$(remote "cd $REMOTE_DIR 2>/dev/null && docker compose exec -T webrelay grep -o 'desk page [0-9a-z-]*' /web/app.js 2>/dev/null | head -n 1" || true)

echo "server:      $HOST, folder ~/$REMOTE_DIR"
echo "there now:   ${page_remote:-nothing found}"
echo "to install:  $page_local, tools at $(git -C "$root" rev-parse --short HEAD)$(git -C "$root" diff --quiet || echo ' + uncommitted changes')"
echo "the relay restarts: doorbells and desks reconnect by themselves, a call in progress breaks"
confirm "Update the server?"

if call_running; then
    [ "$FORCE" = 1 ] || { echo "a call seems to run (voice moved through the relay in the last minute): later, or --force"; exit 1; }
    echo "a call seems to run: going on (--force)"
fi

tar=$root/local/server/com-server.tar.gz
if [ "$PACK" = 1 ]; then
    DAPHNIS_REPO=${DAPHNIS_REPO:-$root/../daphnis} "$here/pack.sh" "$root/local/server"
fi
[ -f "$tar" ] || { echo "no $tar"; exit 1; }

echo "copying $(du -h "$tar" | cut -f1) to $HOST ..."
scp $SSH_OPTS "$tar" "$HOST:com-server.tar.gz"
started=$(remote date -u +%Y-%m-%dT%H:%M:%SZ)
remote "tar xzf com-server.tar.gz -C \$(dirname $REMOTE_DIR) && cd $REMOTE_DIR && ./install.sh" | tail -n 12

echo "checking ..."
ok=1
want=$(remote "cd $REMOTE_DIR && docker compose config --services | wc -l" | tr -d ' ')
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
    up=$(remote "cd $REMOTE_DIR && docker compose ps --status running -q | wc -l" | tr -d ' ')
    [ "$up" = "$want" ] && break
    sleep 5
done
if [ "$up" = "$want" ]; then echo "  services: $up of $want running"; else echo "  SERVICES: only $up of $want running"; ok=0; fi

page_now=$(remote "cd $REMOTE_DIR && docker compose exec -T webrelay grep -o 'desk page [0-9a-z-]*' /web/app.js | head -n 1" || true)
if [ "$page_now" = "$page_local" ]; then echo "  desk page: $page_now"; else echo "  DESK PAGE: '$page_now', expected '$page_local'"; ok=0; fi
code=$(remote "curl -k -s -o /dev/null -w '%{http_code}' https://localhost/" || true)
if [ "$code" = 200 ]; then echo "  https: answers"; else echo "  HTTPS: answer $code"; ok=0; fi

# Each doorbell says hello on its new connection (the firmware service logs it).
echo "  doorbells back (up to 90 s):"
for i in 1 2 3 4 5 6 7 8 9; do
    back=$(remote "cd $REMOTE_DIR && docker compose logs --since $started fwservice 2>&1" | sed -n 's/.*| \(.*: hello, runs .*\)/\1/p' | sort -u)
    [ -n "$back" ] && [ "$i" -ge 3 ] && break
    sleep 10
done
if [ -n "$back" ]; then echo "$back" | sed 's/^/    /'; else echo "    none said hello yet: see  docker compose logs fwservice"; fi
[ "$ok" = 1 ] && echo "done" || { echo "done, with the problems above"; exit 1; }
