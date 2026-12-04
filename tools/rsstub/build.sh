#!/bin/sh
# Build the call server stand-in against daphnis's MoQT crates at a pinned commit,
# without touching the daphnis repository (git archive into a temporary context).
#
#   DAPHNIS_REPO=../daphnis DAPHNIS_COMMIT=b56513e tools/rsstub/build.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
DAPHNIS_REPO=${DAPHNIS_REPO:-$here/../../../daphnis}
DAPHNIS_COMMIT=${DAPHNIS_COMMIT:-b56513e}

ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
mkdir -p "$ctx/com" "$ctx/rsstub"
git -C "$DAPHNIS_REPO" archive --format=tar "$DAPHNIS_COMMIT" crates vendor | tar -x -C "$ctx/com"
cp -R "$here/Cargo.toml" "$here/src" "$ctx/rsstub/"
cp "$here/workspace.toml" "$ctx/Cargo.toml"
docker build -f "$here/Dockerfile" -t "portalis-rsstub:$DAPHNIS_COMMIT" "$ctx"
echo "built portalis-rsstub:$DAPHNIS_COMMIT"
