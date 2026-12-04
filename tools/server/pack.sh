#!/bin/sh
# Builds the server package for an x86_64 internet server:
# amd64 images, compose file, install script, rules and the test issuer
# from the local devtest-data volume (so provisioned doorbells stay valid).
# daphnis's programs (relay, issuer service, firmware service) from DAPHNIS_COMMIT.
#
#   DAPHNIS_REPO=../daphnis tools/server/pack.sh [out-dir]
# The tar holds the issuer's private key: keep it private.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tools=$here/..
DAPHNIS_REPO=${DAPHNIS_REPO:-$tools/../../daphnis}
DAPHNIS_COMMIT=${DAPHNIS_COMMIT:-b56513e}
out=${1:-.}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

git -C "$DAPHNIS_REPO" archive --format=tar "$DAPHNIS_COMMIT" | (mkdir "$work/com" && tar -x -C "$work/com")
cp "$tools/comrelay/Dockerfile" "$work/com/Dockerfile.comrelay"
docker buildx build --platform linux/amd64 --load -t "portalis/comrelay:$DAPHNIS_COMMIT-amd64" -f "$work/com/Dockerfile.comrelay" "$work/com"
docker buildx build --platform linux/amd64 --load -t portalis/devtest:amd64 "$tools/devtest"
docker buildx build --platform linux/amd64 --load -t portalis/webrelay:amd64 "$tools/webrelay"
docker buildx build --platform linux/amd64 --load -t portalis/ntp:amd64 -f "$tools/ntp/Dockerfile" "$tools"
DAPHNIS_REPO="$DAPHNIS_REPO" DAPHNIS_COMMIT="$DAPHNIS_COMMIT" "$tools/fwservice/build.sh" linux/amd64
DAPHNIS_REPO="$DAPHNIS_REPO" DAPHNIS_COMMIT="$DAPHNIS_COMMIT" "$tools/issuer/build.sh" linux/amd64
DAPHNIS_REPO="$DAPHNIS_REPO" DAPHNIS_COMMIT="$DAPHNIS_COMMIT" "$tools/testcall/build.sh" linux/amd64

pkg=$work/com-server
mkdir -p "$pkg/data" "$pkg/state" "$pkg/fw" "$pkg/testcall"     # fw/ files are made by install.sh if missing
cp "$here/install.sh" "$tools/docker/rules.txt" "$pkg/"
docker run --rm -v portalis_devtest-data:/d -v "$pkg/data":/o alpine \
    sh -c 'cp /d/issuer.der /d/issuer.key.pem /o/ && chmod 600 /o/issuer.key.pem'
# The factory CA's certificate only; its key stays in local/factory.
cp "$tools/../local/factory/factory.der" "$pkg/data/"
sed "s/@DAPHNIS_COMMIT@/$DAPHNIS_COMMIT/g" "$here/compose.yaml" > "$pkg/compose.yaml"
sed "s/@DAPHNIS_COMMIT@/$DAPHNIS_COMMIT/g" "$here/README.txt" > "$pkg/README.txt"
docker save "portalis/comrelay:$DAPHNIS_COMMIT-amd64" "portalis/issuer:$DAPHNIS_COMMIT-amd64" portalis/devtest:amd64 portalis/webrelay:amd64 portalis/ntp:amd64 portalis/fwservice:amd64 portalis/testcall:amd64 | gzip > "$pkg/images.tar.gz"
chmod +x "$pkg/install.sh"
COPYFILE_DISABLE=1 tar czf "$out/com-server.tar.gz" -C "$work" com-server
echo "written $out/com-server.tar.gz"
