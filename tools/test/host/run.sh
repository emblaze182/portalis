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

# The time from the servers (components/net/time_rules.c) and the
# certificate check against a floor (x509_valid_at, components/tls13/x509.c).
cc -std=gnu11 -O1 -g -Wall -Wextra -Wno-deprecated-declarations $san -include "$here/stubs/host.h" \
   -I "$ossl/include" -I "$root/components/dcrypto/include" -I "$root/components/tls13/include" \
   -I "$root/components/net/include" \
   "$here/test_time.c" "$root/components/net/time_rules.c" "$here/stubs/crypto_openssl.c" \
   "$root/components/tls13/x509.c" -L "$ossl/lib" -lcrypto -o "$out/test_time"
"$out/test_time"

# The director's answer and the list of directors (main/dir_answer.c).
cc -std=gnu11 -O1 -g -Wall -Wextra $san -include "$here/stubs/host.h" -I "$root/main" -I "$cjson" \
   "$here/test_director.c" "$root/main/dir_answer.c" "$out/cJSON.o" -o "$out/test_director"
"$out/test_director"

# The NAT probe's messages and the search for the NAT's timeout
# (components/quic/qc_probe.c).
cc -std=gnu11 -O1 -g -Wall -Wextra $san -I "$root/components/quic/include" \
   "$here/test_probe.c" "$root/components/quic/qc_probe.c" -o "$out/test_probe"
"$out/test_probe"

# The MoQT client's incoming signal track on a slow line
# (components/moqt/moq_client.c over a stand-in for QUIC).
fz=$here/../fuzz
cc -std=gnu11 -O1 -g -Wall -Wextra $san -include "$here/stubs/host.h" -I "$fz/stubs" \
   -I "$root/components/dcrypto/include" -I "$root/components/tls13/include" \
   -I "$root/components/quic/include" -I "$root/components/moqt/include" \
   "$here/test_moq.c" "$root/components/moqt/moq_client.c" -o "$out/test_moq"
"$out/test_moq"

# AES-128 and GCM in software (components/dcrypto/dc_aes_sw.c): the
# published vectors, then random cases against OpenSSL.
cc -std=gnu11 -O1 -g -Wall -Wextra -Wno-deprecated-declarations $san -I "$ossl/include" \
   -I "$root/components/dcrypto/include" \
   "$here/test_aes.c" "$root/components/dcrypto/dc_aes_sw.c" -L "$ossl/lib" -lcrypto -o "$out/test_aes"
"$out/test_aes"
