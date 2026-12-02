#!/bin/sh
# Factory step for one doorbell: a birth key and certificate from the
# factory CA, written to the board's `birth` partition. The factory CA is
# made on first use in local/factory/ (its key never goes to a server; only
# factory.der does, into the local Docker's devtest-data volume).
#
#   tools/factory/birth.sh [--force] <port> [serial]
# The serial is the board's Ethernet MAC (12 hex digits); read from the
# board when not given. Flash firmware with the `birth` partition first.
# A serial that already has a birth certificate here is refused: two boards
# with the same MAC (copied or blank eFuses) would take each other's place at
# the relay. --force writes it again, for the same board on purpose.
# Needs the ESP-IDF environment (. <esp-idf>/export.sh).
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
force=0
if [ "${1:-}" = "--force" ]; then force=1; shift; fi
port=$1
dir=$root/local/factory
mkdir -p "$dir"
chmod 700 "$dir"

if [ $# -ge 2 ]; then
    serial=$2
else
    serial=$(python -m esptool --port "$port" read-mac 2>/dev/null | sed -n 's/^MAC: *//p' | head -1 | tr -d ':')
fi
serial=$(echo "$serial" | tr 'A-F' 'a-f' | tr -d ':')
case $serial in
    [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
    *) echo "no serial (got '$serial')"; exit 1 ;;
esac
echo "doorbell serial $serial"
if [ -f "$dir/$serial.bin" ] && [ $force -eq 0 ]; then
    echo "REFUSED: serial $serial has a birth certificate already ($dir/$serial.bin)."
    echo "Another board with the same MAC? If it is the same board, run again with --force."
    exit 2
fi

# The chip's unique ID (eFuse OPTIONAL_UNIQUE_ID, 128 bit), read only: recorded
# in the birth certificate (subject serialNumber); empty if the chip has none.
uid=""
if [ $# -lt 2 ]; then
    uid=$(python -m espefuse --port "$port" summary 2>/dev/null | grep -A1 "^OPTIONAL_UNIQUE_ID" |
          sed -n 's/^ *= *\(\([0-9a-f][0-9a-f] \)\{15\}[0-9a-f][0-9a-f]\).*/\1/p' | tr -d ' ')
    case $uid in 00000000000000000000000000000000) uid="" ;; esac
fi
echo "unique ID ${uid:-(none)}"

docker image inspect portalis-devtest >/dev/null 2>&1 ||
    docker compose -f "$root/tools/docker/compose.yaml" build devtest
docker run --rm -v "$dir":/factory portalis-devtest devtest birth /factory "$serial${uid:+/$uid}"
chmod 600 "$dir/factory.key.pem"

python "$IDF_PATH/components/partition_table/parttool.py" --port "$port" \
    --partition-table-file "$root/build/partition_table/partition-table.bin" \
    write_partition --partition-name birth --input "$dir/$serial.bin"

# The enrollment service checks birth certificates against factory.der.
docker run --rm -v portalis_devtest-data:/d -v "$dir":/f:ro alpine sh -c \
    'cmp -s /f/factory.der /d/factory.der || { cp /f/factory.der /d/factory.der; echo changed; }' |
    grep -q changed && docker compose -f "$root/tools/docker/compose.yaml" restart devtest || true
echo "birth certificate written to the board on $port"
