#!/bin/sh
# Sends a firmware image to the demo server's firmware service and says who
# gets it.
#
#   tools/server/fw-send.sh <setup> <version> <serial | canary | all> [--as <setup there>] [--yes]
#     <serial>  one doorbell, by push.txt (12 hex digits, or its full name)
#     canary    the doorbells in canary.txt, by rollout.txt
#     all       every doorbell of that setup, by rollout.txt
#     --as      the folder on the server, when a doorbell still reports an
#               older setup name (p4-eth-display for a board that now runs p4-eth)
#
# The image is local/server/fw/<setup>/<version>.bin, signed, built for the
# server by fw-build.sh. An image built for another network is refused: a
# doorbell that installs it cannot register and is gone until its bootloader
# goes back after 5 minutes (it happened, 2026-11-28). A version number is
# never used twice: relays keep an image as unchanging, so an image already
# there under that number must be the same.
set -eu
. "$(dirname "$0")/remote.sh"
YES=0; AS=
[ $# -ge 3 ] || { sed -n '2,13p' "$0"; exit 1; }
setup=$1; version=$2; who=$3; shift 3
while [ $# -gt 0 ]; do
    case $1 in
        --yes) YES=1 ;;
        --as) AS=$2; shift ;;
        *) echo "unknown: $1"; exit 1 ;;
    esac
    shift
done
there=${AS:-$setup}
# Names as the doorbells report them: a typing slip must not make a folder
# no doorbell asks for.
for name in "$setup" "$there"; do
    case $name in *[!a-z0-9-]*|'') echo "not a setup name: '$name'"; exit 1 ;; esac
done
case $version in *[!0-9.]*|'') echo "not a version: '$version'"; exit 1 ;; esac
image=$root/local/server/fw/$setup/$version.bin
[ -f "$image" ] || { echo "no $image"; exit 1; }
# A signed image ends in one 4 KB signature sector that starts with 0xe7.
size=$(wc -c < "$image" | tr -d ' ')
magic=$(dd if="$image" bs=1 skip=$((size - 4096)) count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')
[ "$magic" = e7 ] || { echo "$image is not signed"; exit 1; }
# The relay address built into the image must be this server's.
addr=${HOST#*@}
LC_ALL=C grep -a -q -F "$addr" "$image" || {
    echo "$image is not built for $addr (its relay address is another): build it with fw-build.sh"
    exit 1
}
sum=$(shasum -a 256 "$image" | cut -d' ' -f1)

# What says it arrived: one doorbell's own hello (another doorbell, sent
# the same version before, may say hello meanwhile); for a rollout the first.
case $who in
    canary|all) line="$there $version $who"; file=rollout.txt; key=$there
                arrived="hello, runs $version "; whom="a doorbell" ;;
    *) line="$who $version"; file=push.txt; key=$who
       arrived="$who: hello, runs $version "; whom=$who ;;
esac
echo "server:  $HOST, folder ~/$REMOTE_DIR"
echo "image:   $setup $version, $size bytes, sha256 $(echo "$sum" | cut -c1-16)..., to fw/$there/$version.bin"
echo "$file: $line"
confirm "Send it?"

have=$(remote "sha256sum $REMOTE_DIR/fw/$there/$version.bin 2>/dev/null | cut -d' ' -f1" || true)
if [ -n "$have" ] && [ "$have" != "$sum" ]; then
    echo "fw/$there/$version.bin is there already with other content: a version number is never used twice"
    exit 1
fi
started=$(remote date -u +%Y-%m-%dT%H:%M:%SZ)
if [ -z "$have" ]; then
    remote "mkdir -p $REMOTE_DIR/fw/$there"
    scp $SSH_OPTS "$image" "$HOST:$REMOTE_DIR/fw/$there/$version.bin.part"
    remote "mv $REMOTE_DIR/fw/$there/$version.bin.part $REMOTE_DIR/fw/$there/$version.bin"
fi
# The line for this doorbell or setup replaces an older one.
remote "cd $REMOTE_DIR/fw && { grep -v '^$key ' $file; echo '$line'; } > $file.new && mv $file.new $file && echo '$file now:' && cat $file"

echo "the firmware service (up to 3 min; a doorbell in a call waits for its end):"
seen=
for i in $(seq 1 36); do
    log=$(remote "cd $REMOTE_DIR && docker compose logs --since $started fwservice 2>&1" | sed 's/^[^|]*| //')
    new=$(printf '%s\n' "$log" | grep -vxF "$seen" || true)
    [ -n "$new" ] && printf '%s\n' "$new" | sed 's/^/  /'
    seen=$log
    printf '%s\n' "$log" | grep -qF "$arrived" && { echo "$whom runs $version"; exit 0; }
    sleep 5
done
echo "$whom did not report $version yet: see  docker compose logs fwservice  on the server"
