#!/bin/sh
# Build the daphnis relay natively for this computer (not in Docker), from the
# pinned daphnis commit, without touching the daphnis repository: the "local" relay
# between the doorbell and the core relay, which needs the LAN's multicast
# for discovery, which Docker Desktop on macOS does not pass.
#
#   DAPHNIS_REPO=../daphnis DAPHNIS_COMMIT=b56513e tools/localrelay/build.sh
# Needs Rust (rustup). The binary: build-localrelay/moqt-relay.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$here/../..
DAPHNIS_REPO=${DAPHNIS_REPO:-$root/../daphnis}
DAPHNIS_COMMIT=${DAPHNIS_COMMIT:-b56513e}
out=$root/build-localrelay
src=$out/com-$DAPHNIS_COMMIT
if [ ! -d "$src" ]; then
    mkdir -p "$src"
    git -C "$DAPHNIS_REPO" archive --format=tar "$DAPHNIS_COMMIT" | tar -x -C "$src"
fi
. "$HOME/.cargo/env"
cargo build --manifest-path "$src/Cargo.toml" --release --locked -p moqt-relay --bin moqt-relay
cp "$src/target/release/moqt-relay" "$out/moqt-relay"
echo "built $out/moqt-relay from daphnis $DAPHNIS_COMMIT"
