#!/bin/sh
# Build the firmware service against daphnis's MoQT crates at a pinned commit,
# without touching the daphnis repository (git archive into a temporary context).
#
#   DAPHNIS_REPO=../daphnis DAPHNIS_COMMIT=b56513e tools/fwservice/build.sh [platform]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
DAPHNIS_REPO=${DAPHNIS_REPO:-$here/../../../daphnis}
DAPHNIS_COMMIT=${DAPHNIS_COMMIT:-b56513e}
platform=${1:-}

ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
mkdir -p "$ctx/com" "$ctx/fwservice"
git -C "$DAPHNIS_REPO" archive --format=tar "$DAPHNIS_COMMIT" crates vendor | tar -x -C "$ctx/com"
cp -R "$here/Cargo.toml" "$here/src" "$ctx/fwservice/"
cp "$here/workspace.toml" "$ctx/Cargo.toml"
if [ -n "$platform" ]; then
    docker buildx build --platform "$platform" --load -f "$here/Dockerfile" -t "portalis/fwservice:amd64" "$ctx"
else
    docker build -f "$here/Dockerfile" -t "portalis-fwservice:$DAPHNIS_COMMIT" "$ctx"
fi
