#!/bin/sh
# Builds and runs the parser tests on this computer (no board, no ESP-IDF):
#   tools/test/host/run.sh
# Needs a C compiler (cc) and the project's cJSON under managed_components/
# (there after the first firmware build).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$here/../../..
cjson=$root/managed_components/espressif__cjson/cJSON
[ -f "$cjson/cJSON.c" ] || { echo "no $cjson: build the firmware once first"; exit 1; }
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
san="-fsanitize=address,undefined -fno-sanitize-recover=undefined"
cc -std=gnu11 -O1 -g -w $san -c "$cjson/cJSON.c" -o "$out/cJSON.o"        # the library: its warnings are not ours
cc -std=gnu11 -O1 -g -Wall -Wextra $san -include "$here/stubs/host.h" \
   -I "$here/stubs" -I "$root/main" -I "$cjson" \
   "$here/test_parsers.c" "$root/main/app_signal.c" "$root/main/app_media.c" "$out/cJSON.o" \
   -o "$out/test_parsers"
"$out/test_parsers"

# The signed renewal request, checked with OpenSSL (x509.c with the
# firmware's crypto calls done by OpenSSL, stubs/crypto_openssl.c).
ossl=${OPENSSL_DIR:-$(brew --prefix openssl@3 2>/dev/null || echo /usr)}
[ -f "$ossl/include/openssl/ecdsa.h" ] || { echo "no OpenSSL 3 headers (OPENSSL_DIR): renewal test skipped"; exit 1; }
cc -std=gnu11 -O1 -g -Wall -Wextra -Wno-deprecated-declarations $san -include "$here/stubs/host.h" \
   -I "$ossl/include" -I "$root/components/dcrypto/include" -I "$root/components/tls13/include" \
   "$here/test_renewal.c" "$here/stubs/crypto_openssl.c" "$root/components/tls13/x509.c" \
   -L "$ossl/lib" -lcrypto -o "$out/test_renewal"
"$out/test_renewal"
