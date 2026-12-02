#!/bin/sh
# Copies the test issuer's certificate (public) from the local Docker's
# devtest-data volume to local/issuer.der, where the firmware build takes
# it from: the doorbell checks every server against it.
# local/ is not part of the repository.
#   tools/factory/issuer.sh
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$root/local"
docker run --rm -v portalis_devtest-data:/d:ro -v "$root/local":/o alpine cp /d/issuer.der /o/issuer.der
echo "written local/issuer.der"
