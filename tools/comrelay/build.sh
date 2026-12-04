#!/bin/sh
# Build the daphnis relay image from a pinned commit of the daphnis repository,
# without touching that repository: the commit is exported with git archive
# into a temporary build context.
#
#   DAPHNIS_REPO=../daphnis DAPHNIS_COMMIT=b56513e tools/comrelay/build.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
DAPHNIS_REPO=${DAPHNIS_REPO:-$here/../../../daphnis}
DAPHNIS_COMMIT=${DAPHNIS_COMMIT:-b56513e}

ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
git -C "$DAPHNIS_REPO" archive --format=tar "$DAPHNIS_COMMIT" | tar -x -C "$ctx"
cp "$here/Dockerfile" "$ctx/Dockerfile.comrelay"
docker build -f "$ctx/Dockerfile.comrelay" -t "portalis-comrelay:$DAPHNIS_COMMIT" "$ctx"
echo "built portalis-comrelay:$DAPHNIS_COMMIT from $(git -C "$DAPHNIS_REPO" rev-parse "$DAPHNIS_COMMIT")"
