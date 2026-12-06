#!/bin/sh
# In the fuzz container (run.sh starts it): builds the harnesses from the
# firmware's sources, makes the seeds, replays every input found before,
# then fuzzes each target for SECONDS.
#   inner.sh SECONDS TARGET...
# /src is the project (read-only), /out the work folder (corpora, findings).
set -eu
secs=$1; shift
src=/src
fz=$src/tools/test/fuzz
out=/out
mkdir -p "$out/bin" "$out/found"

cflags="-g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer \
  -Wall -Wextra -Wno-unused-parameter -I $fz -I $fz/stubs \
  -I $src/components/dcrypto/include -I $src/components/tls13/include \
  -I $src/components/quic/include -I $src/components/moqt/include"
crypto="$out/bin/dc_sha256.o $out/bin/fz_crypto.o"
objflags=$(echo "$cflags" | sed 's/-fsanitize=fuzzer,/-fsanitize=fuzzer-no-link,/')
# dc_sha256.c as on the board; its dc_equal is renamed so fz_crypto.c's is used.
clang $objflags -Ddc_equal=dc_equal_real -c "$src/components/dcrypto/dc_sha256.c" -o "$out/bin/dc_sha256.o"
clang $objflags -c "$fz/fz_crypto.c" -o "$out/bin/fz_crypto.o"

tls="$src/components/tls13/tls13_client.c $src/components/tls13/x509.c"
build() {   # target, sources...
    t=$1; shift
    clang $cflags "$fz/fuzz_$t.c" "$@" $crypto -o "$out/bin/fuzz_$t"
}
build x509 "$src/components/tls13/x509.c"
build tls $tls
build quic "$src/components/quic/qc_conn.c" "$src/components/quic/qc_probe.c" $tls
build moq "$src/components/moqt/moq_client.c"
cjson=$src/managed_components/espressif__cjson/cJSON
build director -I "$src/main" -I "$cjson" "$src/main/dir_answer.c" "$cjson/cJSON.c"

python3 "$fz/seeds.py" "$out"
export FUZZ_CA=$out/ca.der

status=0
for t in "$@"; do
    echo "=== $t"
    # Seeds: how far each one gets.
    for f in "$out/seeds/$t"/*; do
        printf '  seed %s: ' "$(basename "$f")"
        FUZZ_VERBOSE=1 "$out/bin/fuzz_$t" "$f" 2>/dev/null | grep -v -E "^(INFO|Running|Executed|\*\*\*|MERGE)" | grep . | tail -1 || echo
    done
    # Everything found before must pass now.
    if [ -d "$fz/found/$t" ] && [ -n "$(ls "$fz/found/$t")" ]; then
        if "$out/bin/fuzz_$t" -runs=0 "$fz/found/$t"/* >"$out/replay-$t.log" 2>&1; then
            echo "  found before: $(ls "$fz/found/$t" | wc -l) inputs, all pass"
        else
            echo "  found before: FAILS again, see $out/replay-$t.log"
            status=1
            continue
        fi
    fi
    [ "$secs" -gt 0 ] || continue
    mkdir -p "$out/corpus/$t" "$out/found/$t"
    cp -n "$out/seeds/$t"/* "$out/corpus/$t/" 2>/dev/null || true
    if "$out/bin/fuzz_$t" -max_total_time="$secs" -max_len=8192 -timeout=10 -rss_limit_mb=2048 \
        -print_final_stats=1 -artifact_prefix="$out/found/$t/" "$out/corpus/$t" >"$out/fuzz-$t.log" 2>&1; then
        echo "  fuzzed $secs s: nothing found"
    else
        echo "  fuzzed: FOUND, see $out/fuzz-$t.log and $out/found/$t/"
        grep -E "^==[0-9]+==ERROR|SUMMARY|runtime error|ALARM|leak" "$out/fuzz-$t.log" | head -5 | sed 's/^/    /'
        status=1
    fi
    grep -E "^stat::(number_of_executed_units|new_units_added|peak_rss_mb)" "$out/fuzz-$t.log" | tr '\n' ' ' | sed 's/^/  /'
    echo
    printf '  coverage: '; grep -o "cov: [0-9]*" "$out/fuzz-$t.log" | tail -1
done
exit $status
