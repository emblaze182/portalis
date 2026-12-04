#!/bin/sh
# Build daphnis's issuer image from a pinned commit of the daphnis repository, without
# touching that repository: the commit is exported with git archive into a
# temporary build context.
#
#   DAPHNIS_REPO=../daphnis DAPHNIS_COMMIT=b56513e tools/issuer/build.sh [platform]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
DAPHNIS_REPO=${DAPHNIS_REPO:-$here/../../../daphnis}
DAPHNIS_COMMIT=${DAPHNIS_COMMIT:-b56513e}
platform=${1:-}

ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
git -C "$DAPHNIS_REPO" archive --format=tar "$DAPHNIS_COMMIT" | tar -x -C "$ctx"
cp "$here/Dockerfile" "$ctx/Dockerfile.issuer"
if [ -n "$platform" ]; then
    docker buildx build --platform "$platform" --load -f "$ctx/Dockerfile.issuer" -t "portalis/issuer:$DAPHNIS_COMMIT-amd64" "$ctx"
else
    docker build -f "$ctx/Dockerfile.issuer" -t "portalis-issuer:$DAPHNIS_COMMIT" "$ctx"
fi
echo "built the issuer from daphnis $(git -C "$DAPHNIS_REPO" rev-parse "$DAPHNIS_COMMIT")"
