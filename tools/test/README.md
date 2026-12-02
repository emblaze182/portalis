# Tests

Tests on the computer (`host/`, `fuzz/`), and helpers for testing a doorbell on the
bench against the local stack (`tools/docker`). The helpers print what
happened; reading the output is the check.

## On the computer, no board: `host/`

The readers of text from the network (signals, the media description of a
call) built from the firmware's own sources and run with the address and
undefined-behaviour sanitizers: checks of what they take and refuse, and
200 000 rounds of random and damaged input.

```
tools/test/host/run.sh        # "88 checks, 0 failed", then "renewal: 3605 checks, 0 failed"
```

Run it after any change to `main/app_signal.c` or `main/app_media.c`.

The same run checks the signed renewal request from `components/tls13/x509.c`
with OpenSSL 3 (Homebrew's, or `OPENSSL_DIR`): the firmware's crypto calls are done by
OpenSSL (`stubs/crypto_openssl.c`), and the test reads 300 requests back as daphnis's issuer
does: layout, the signature over the label and the signed bytes, the PKCS#10 request,
and a changed byte or another key refused. Run it after any change to `x509.c`.

## Fuzzing what the doorbell reads from the network: `fuzz/`

The certificate reader (`x509`), the TLS client (`tls`), the QUIC client
(`quic`, with TLS under it) and the MoQT client (`moq`), each built from the
firmware's own sources with libFuzzer and the address and undefined-behaviour
sanitizers, in a Docker container (Apple's clang has no libFuzzer). Every
input also checks for memory leaks.

```
tools/test/fuzz/run.sh                # 300 s per target, all four
tools/test/fuzz/run.sh 1800 quic moq  # longer, some
tools/test/fuzz/run.sh 0              # seeds and earlier findings only
```

So random input gets past the doors, the crypto is opened up in this build
only (`fz_crypto.c`): AES-GCM takes any tag, header protection is off, every
signature is valid and the server's Finished is always right; SHA-256, HMAC
and HKDF are the firmware's own. The "random" bytes are fixed (`0x5A`), so our
connection IDs are known. `seeds.py` makes a test issuer and starting inputs
that go all the way: the relay's handshake, the MoQT setup, signals, voice,
a picture in pieces and a firmware fetch; the run prints how far each seed gets.

Corpora stay in `build-fuzz/` between runs. A finding lands in
`build-fuzz/found/<target>/`; once fixed, it goes to `tools/test/fuzz/found/
<target>/`, which every run replays first.

## The doorbell's console: `doorlog.py`

Reads the serial log for some seconds and types console lines at set times.

```
. <esp-idf>/export.sh
PORT=/dev/cu.usbmodemXXXX python3 tools/test/doorlog.py 6 1:x 2:status
PORT=/dev/cu.usbmodemXXXX python3 tools/test/doorlog.py 4 1:x 2:ring
```

The first line typed after opening the port is often garbled, so `x` goes first.

## A headless desk: `desk/`

Each test opens the desk page in a headless browser inside the web relay's
network, logs in and prints the doorbell's row whenever it changes.
`BELL` is a part of the doorbell's device name (its serial).

```
BELL=<serial> tools/test/desk/run.sh panel.mjs          # list, settings panel, log; TEST=1: a test call too
BELL=<serial> tools/test/desk/run.sh calls.mjs          # ring answered, ended, callback
BELL=<serial> tools/test/desk/run.sh dead-ring.mjs      # a ring whose doorbell dies
BELL=<serial> tools/test/desk/run.sh dead-answer.mjs    # answering a ring whose doorbell died
BELL=<serial> tools/test/desk/run.sh dead-call.mjs      # a doorbell that dies in a call
BELL=<serial> tools/test/desk/run.sh long-call.mjs      # a call held for WATCH_S; NOMIC=1: no microphone (silence packets)
```

Close every other desk first: another desk rings too and may answer the
test's ring. The ring comes from the doorbell's console meanwhile (`ring`, with
`doorlog.py`). The headless browser cannot decode H.264: the doorbell's
picture is checked in a real browser.

### Fuzzing the desk: `fuzz-desk.mjs`

```
tools/test/desk/run.sh fuzz-desk.mjs                     # 200 rounds of 60 actions
SEED=<n> ROUNDS=1 tools/test/desk/run.sh fuzz-desk.mjs   # one round again
```

The desk page with its real `app.js`, `moqt.js`, `voice.js` and `video.js`,
but a WebTransport that goes nowhere (`fakewt.js`, put in before the page's
code): it plays the relay and brings in misbehaving doorbells. They send
signals with broken words and call IDs, media descriptions, settings and
status of the wrong shapes (good ones with a value swapped for another type),
voice datagrams and H.264 pictures of random bytes, cut and changed streams,
requests the desk does not know, dropped sessions; meanwhile random buttons
are pressed. After each round a good doorbell rings and ends, and the desk
must show both. A round fails on an error the page does not catch, a page
that stops answering, or a ring that does not show. No relay and no doorbell
are used (the NANO is not touched); the page logs in at the local web relay
and its `/log` is not written. A round depends on timing, so `SEED` repeats
it closely, not exactly.

## Chaos on the bench: `chaos/`

A real doorbell, the local stack and a headless desk that answers every ring
after 2 s and ends after 20 s (`desk/chaos-desk.mjs`), with faults between the
doorbell and the relay: for the run, udp 17443 goes to a proxy
(`chaos/proxy.py`, added by `chaos/compose.chaos.yaml`) that passes the
doorbell's packets on with loss, delay, reordering, duplicates, cuts and new
source ports as a NAT gives, set per scenario. Scenarios also restart the
relay, the web relay and the services in a call, and stop the web relay for 40 s.

```
. <esp-idf>/export.sh
PORT=/dev/cu.usbmodemXXXX BELL=<serial> python3 tools/test/chaos/run.py            # all, about 25 min
PORT=/dev/cu.usbmodemXXXX BELL=<serial> python3 tools/test/chaos/run.py clean cut40-call
PORT=/dev/cu.usbmodemXXXX BELL=<serial> caffeinate -i python3 tools/test/chaos/run.py --soak 10   # a night
```

`--soak HOURS [--seed N]` draws scenarios at random (the network faults three times as often as the restarts),
each followed by 30 to 120 s of quiet, and writes one line per round to `build-chaos/soak.csv` (result, call
breaks by the doorbell and by the desk, session ends, the doorbell's free memory, its MoQT tracks and QUIC
streams in use from `perf`); a summary every hour and at the end. A crash is counted and
the soak goes on. `caffeinate -i` keeps the Mac awake; it must stay on power.

Each scenario rings from the doorbell's console; afterwards the faults are
cleared and within 90 s the doorbell must be registered, without a call, and
the desk idle. A call broken in a scenario that should not break one fails it
too: by the doorbell, or ended by the desk with "doorbell gone", "no
response from the doorbell" or "connection to it lost"; only the cuts during
the answer or over 11 s, `burst50` and the restarts of relay and web relay
(`MAY_BREAK`) may. A round fails too when the desk answered no ring, or the
task watchdog fired (a task kept the others from running); in a soak
also when the MoQT tracks stay above their level before it. A restart or crash on the console stops the run. `CALLPERF=1` types `perf` every 6 s while the desk talks, so the doorbell's slots in a call are in `serial.log`. Memory (console
`perf`) is compared before and after. At the end the stack is as before.
Logs in `build-chaos/`. It rings the doorbell many times and restarts parts of
the stack: only when nobody uses them; close other desks first.

## Stopping a doorbell as if it died

Over USB, without touching it: the chip is reset into its ROM download mode
and stays silent there, with no goodbye to the relay.

```
python3 -m esptool --chip esp32p4 -p <port> --after no_reset chip-id    # dies
python3 -m esptool --chip esp32p4 -p <port> chip-id                     # starts again
```

The relay drops a doorbell that died after its idle timeout (30 s), so a
`dead-ring.mjs` run with `WATCH_S=60` also shows what the desk does then.

## A wrongly signed image

Sign a copy of the unsigned image with a throwaway key made outside the
repository and outside `local/release/`, put it in `local/fw/<setup>/` under
a version number never used otherwise, and name it in `push.txt`. The
doorbell must refuse it with "signature not valid (checked in memory, nothing
written)". Remove the image afterwards.

```
espsecure generate-signing-key --version 2 --scheme ecdsa256 /tmp/throwaway.pem
espsecure sign-data --version 2 --keyfile /tmp/throwaway.pem --output bad.bin build/portalis-unsigned.bin
```

## A desk that dies in a call

Run `long-call.mjs` with `WATCH_S=120` and, in the call, `docker kill desk-test`. Within 31 s the doorbell's log must say "no attention signal for ... s: the call is broken" and ring again (the doorbell has no media timeout). It rings until a desk answers (or 5 minutes), and its console refuses `restart` in a call: answer and end it with `WATCH_S=3 ... long-call.mjs`.
