#!/usr/bin/env python3
"""Chaos tests on the bench: a real doorbell, the local stack,
a headless desk that answers every ring, and faults in between.

    . <esp-idf>/export.sh          (pyserial)
    PORT=/dev/cu.usbmodemXXXX BELL=<serial> python3 tools/test/chaos/run.py [SCENARIO ...]
    PORT=... BELL=... caffeinate -i python3 tools/test/chaos/run.py --soak HOURS [--seed N]

The doorbell's udp 17443 goes through the chaos proxy (proxy.py) for the
run; afterwards the stack is as before. Each scenario rings the doorbell
from its console, a desk answers after 2 s and ends after 20 s, while the
scenario's faults act. Then the faults are cleared and the doorbell must
come back: registered at the relay, no call, and the desk idle, within
90 s. A restart of the doorbell, a crash on its console, or no recovery
fails the run; so does a call broken (by the doorbell or ended by the desk:
"doorbell gone", "no response from the doorbell", "connection to it lost")
in a scenario that should not break one (all but MAY_BREAK). Its memory is compared before and after (console `perf`).

--soak: for HOURS, scenarios drawn at random (the network ones more often
than the restarts), each followed by 30 to 120 s of quiet; after every round
the doorbell's memory (console `perf`) goes to build-chaos/soak.csv, and a
summary is written every hour and at the end. A crash does not stop a soak:
it is counted and the soak goes on. `caffeinate -i` keeps the Mac awake.

Rings the doorbell many times and restarts relay and services: only when
nobody uses the doorbell or the local desk. Log: build-chaos/.
"""
import random
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request

import serial

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
DOCKER = os.path.join(ROOT, "tools", "docker")
OUT = os.path.join(ROOT, "build-chaos")
COMPOSE = ["docker", "compose", "-f", "compose.yaml", "-f", "../test/chaos/compose.chaos.yaml"]
PORT = os.environ.get("PORT")
BELL = os.environ.get("BELL")
if not PORT or not BELL:
    sys.exit(__doc__)

# Scenarios whose faults may break a call: cuts longer than the desk's 11 s
# without voice or during the answer, half the packets lost for 20 s,
# restarts of the relay or the web relay.
MAY_BREAK = {"cut40-call", "cut15-ring", "burst50", "relay", "webrelay", "webrelay-away"}
DESK_BREAK = re.compile(r"doorbell gone|no response from the doorbell|connection to it lost")

# name: (faults at the start, [(second, action)], seconds to watch)
# Actions: ("cut", s), ("rebind",), ("set", {...}), ("clear",), ("restart" | "stop" | "start", [services])
SCENARIOS = {
    "clean":      ({}, [], 35),
    "loss5":      ({"loss": 0.05}, [], 40),
    "loss20":     ({"loss": 0.20}, [], 45),
    "delay":      ({"delay": 150, "jitter": 50}, [], 45),
    "reorder":    ({"reorder": 0.10, "dup": 0.05}, [], 40),
    "cut8-call":  ({}, [(10, ("cut", 8))], 50),
    "cut40-call": ({}, [(10, ("cut", 40))], 100),
    "cut15-ring": ({}, [(1, ("cut", 15))], 70),
    "rebind":     ({}, [(10, ("rebind",)), (16, ("rebind",))], 45),
    "burst50":    ({}, [(8, ("set", {"loss": 0.5})), (28, ("clear",))], 60),
    "relay":      ({}, [(10, ("restart", ["comrelay", "issuer"]))], 100),
    "webrelay":   ({}, [(10, ("restart", ["webrelay"]))], 80),
    "webrelay-away": ({}, [(10, ("stop", ["webrelay"])), (50, ("start", ["webrelay"]))], 120),
    "fwservice":  ({}, [(5, ("restart", ["fwservice", "testcall"]))], 40),
}

t0 = time.time()
lines = []                        # (time, text) from the doorbell's console
lock = threading.Lock()
os.makedirs(OUT, exist_ok=True)
# The last run's logs are kept, in a folder named by when that run ended.
_last = [f for f in ("run.log", "serial.log", "relay.log", "soak.csv") if os.path.exists(os.path.join(OUT, f))]
if _last:
    _ended = max(os.path.getmtime(os.path.join(OUT, f)) for f in _last)
    _keep = os.path.join(OUT, "run-" + time.strftime("%Y%m%d-%H%M%S", time.gmtime(_ended)))
    os.makedirs(_keep, exist_ok=True)
    for f in _last:
        os.replace(os.path.join(OUT, f), os.path.join(_keep, f))
slog = open(os.path.join(OUT, "serial.log"), "w")
rlog = open(os.path.join(OUT, "run.log"), "w")


def say(*a):
    text = "%7.1f  %s" % (time.time() - t0, " ".join(str(x) for x in a))
    print(text, flush=True)
    rlog.write(text + "\n")
    rlog.flush()


# --- the doorbell's console ---------------------------------------------------

ser = serial.Serial(PORT, 115200, timeout=0.2)


def reader():
    buf = b""
    while True:
        buf += ser.read(4096)
        while b"\n" in buf:
            raw, buf = buf.split(b"\n", 1)
            text = raw.decode("utf-8", "replace").rstrip("\r")
            with lock:
                lines.append((time.time(), text))
            slog.write("%7.1f %s\n" % (time.time() - t0, text))
            slog.flush()


threading.Thread(target=reader, daemon=True).start()


def type_line(text):
    ser.write((text + "\n").encode())


def since(t):
    with lock:
        return [x for (tt, x) in lines if tt >= t]


CRASH = re.compile(r"ESP-ROM:|rst:0x|Guru Meditation|abort\(\) was called|Backtrace:|assert failed|Stack smashing")
# A task that does not let the others run: not a crash, the doorbell
# goes on, but the round fails.
STUCK = re.compile(r"task_wdt: Task watchdog got triggered")


def doorbell_state(t):
    """From the console since `t`: (online, call state, crash lines)."""
    online, call, crash = None, None, []
    for x in since(t):
        if "registered, " in x:
            online = True
        if "session ended after" in x or "network link lost" in x:
            online = False
        m = re.search(r"call: .* -> (\w+)", x)
        if m:
            call = m.group(1)
        if CRASH.search(x):
            crash.append(x)
    return online, call, crash


def perf():
    """(internal free, lowest, PSRAM free, lowest, MoQT tracks, closing, our streams, the relay's), or None."""
    t = time.time()
    type_line("perf")
    time.sleep(7)                                         # it measures over 5 s
    mem = slots = None
    for x in since(t):
        m = re.search(r"internal RAM free (\d+) kB \(lowest (\d+) kB\), PSRAM free (\d+) kB \(lowest (\d+) kB\)", x)
        if m:
            mem = tuple(int(v) for v in m.groups())
        m = SLOTS.search(x)
        if m:
            slots = tuple(int(v) for v in m.groups())
    if mem is None:
        return None
    return mem + (slots or (None, None, None, None))


# --- the proxy and the stack ---------------------------------------------------

def proxy(path):
    try:
        with urllib.request.urlopen("http://127.0.0.1:17480" + path, timeout=5) as r:
            return json.loads(r.read())
    except Exception as e:
        return {"error": str(e)}


def compose(*args, chaos=True):
    cmd = (COMPOSE if chaos else ["docker", "compose"]) + list(args)
    return subprocess.run(cmd, cwd=DOCKER, capture_output=True, text=True)


# --- the desk -------------------------------------------------------------------

desk_events = []
desk_stopping = threading.Event()   # the run ends: the desk is not started again


def desk():
    # Started again if it ends (a soak runs for hours).
    while True:
        desk_once()
        if desk_stopping.is_set():
            return
        say("desk ended; starting it again")
        subprocess.run(["docker", "rm", "-f", "desk-test"], capture_output=True)
        time.sleep(5)


def call_perf():
    # CALLPERF=1: the doorbell's `perf` every 6 s while the desk talks, so its
    # slots in a call are in serial.log (where an operator's `end` is lost).
    while True:
        time.sleep(6)
        if desk_events and desk_events[-1][1] == "talking":
            type_line("perf")


def desk_once():
    # On the stack's network, not in the web relay's: it survives a restart
    # of the web relay as a desk on another computer does.
    p = subprocess.Popen(["sh", os.path.join(ROOT, "tools", "test", "desk", "run.sh"), "chaos-desk.mjs"],
                         env={**os.environ, "BELL": BELL, "DESK_NET": "portalis_default",
                              "DESK_URL": "https://webrelay:8443"}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for line in p.stdout:
        line = line.rstrip()
        if line.startswith("LOG ") and not os.environ.get("DESKLOG"):
            continue
        if line.startswith("EVENT "):
            _, _, what, *rest = line.split(" ", 3)
            desk_events.append((time.time(), what, rest[0] if rest else ""))
            say("desk:", line[6:][:150])
        elif line:
            say("desk says:", line[:150])
    return p


# --- one scenario ------------------------------------------------------------------

def desk_state():
    return desk_events[-1][1] if desk_events else None


SLOTS = re.compile(r"slots: tracks (\d+) of \d+ .*closing (\d+); streams ours (\d+), the relay's (\d+)")


def run(name):
    faults, actions, watch = SCENARIOS[name]
    say("=== %s" % name)
    proxy("/clear")
    if faults:
        proxy("/set?" + "&".join("%s=%s" % kv for kv in faults.items()))
    start = time.time()
    type_line("ring")
    pending = sorted(actions, key=lambda a: a[0])
    while time.time() - start < watch:
        while pending and time.time() - start >= pending[0][0]:
            _, act = pending.pop(0)
            say("action:", act)
            if act[0] == "cut":
                proxy("/cut?s=%s" % act[1])
            elif act[0] == "rebind":
                proxy("/rebind")
            elif act[0] == "set":
                proxy("/set?" + "&".join("%s=%s" % kv for kv in act[1].items()))
            elif act[0] == "clear":
                proxy("/clear")
            elif act[0] in ("restart", "stop", "start"):
                r = compose(act[0], *act[1])
                say(act[0], act[1], "" if r.returncode == 0 else r.stderr[-200:])
        time.sleep(0.5)
    st = proxy("/stats")
    proxy("/clear")
    # Recovery: registered, no call, desk idle.
    deadline = time.time() + 90
    online, call, crash = doorbell_state(start)
    while time.time() < deadline:
        online, call, crash = doorbell_state(start)
        if crash:
            break
        if online is not False and call in (None, "idle") and desk_state() in ("idle", None):
            break
        time.sleep(1)
    sess_ends = sum("session ended after" in x for x in since(start))
    breaks = sum("the call is broken" in x or "desk lost" in x for x in since(start))
    answers = sum(1 for (t, w, _) in desk_events if t >= start and w == "answer")
    desk_breaks = sum(1 for (t, w, r) in desk_events if t >= start and w == "idle" and DESK_BREAK.search(r))
    stuck = sum(1 for x in since(start) if STUCK.search(x))
    back = not crash and online is not False and call in (None, "idle") and desk_state() in ("idle", None)
    unbroken = name in MAY_BREAK or (breaks == 0 and desk_breaks == 0)
    # Every round rings and the desk answers every ring (3.4 hours of
    # rounds without one answer were counted OK).
    ok = back and unbroken and answers > 0 and stuck == 0
    say("result %s: %s; answered %d, call breaks %d, ended by the desk %d, session ends %d, back after %.0f s; proxy: %s" % (
        name, "OK" if ok else "FAILED", answers, breaks, desk_breaks, sess_ends, time.time() - start - watch,
        {k: st.get(k) for k in ("up", "down", "dropped", "cut", "duplicated", "reordered", "rebinds")}))
    for x in crash:
        say("  CRASH:", x[:200])
    if not back and not crash:
        say("  not back: online %s, call %s, desk %s" % (online, call, desk_state()))
    if not unbroken:
        say("  a call broken, which %s should not do" % name)
    if answers == 0:
        say("  no ring answered")
    if stuck:
        say("  the task watchdog fired %d times: a task kept the others from running" % stuck)
    run.last = {"answers": answers, "breaks": breaks, "desk_breaks": desk_breaks, "session_ends": sess_ends}
    return ok, bool(crash)


# The soak's draw: the network faults three times as often as the restarts.
SOAK_WEIGHTS = {"clean": 3, "loss5": 3, "loss20": 3, "delay": 3, "reorder": 3, "cut8-call": 3, "cut15-ring": 3,
                "rebind": 3, "burst50": 3, "cut40-call": 1, "relay": 1, "webrelay": 1, "webrelay-away": 1, "fwservice": 1}


def soak(hours, seed):
    rnd = random.Random(seed)
    say("soak for %.1f h, seed %d" % (hours, seed))
    csv = open(os.path.join(OUT, "soak.csv"), "w")
    csv.write("t_s,scenario,ok,crash,answers,breaks,desk_breaks,session_ends,internal_free_kb,internal_low_kb,"
              "psram_free_kb,psram_low_kb,tracks,closing,own_streams,relay_streams\n")
    end = time.time() + hours * 3600
    rows, next_summary = [], time.time() + 3600
    names, weights = list(SOAK_WEIGHTS), list(SOAK_WEIGHTS.values())
    # The tracks after the first round are the level: before it, the
    # doorbell may not yet have opened its outgoing signal track, which it
    # keeps from its first ring on.
    base_tracks = None

    def summary(final):
        done = len(rows)
        bad = [r for r in rows if not r[2]]
        crashes = sum(1 for r in rows if r[3])
        mem = [r for r in rows if r[8] is not None]
        trk = [r for r in rows if r[12] is not None]
        say("%s: %d rounds in %.1f h, %d not OK, %d crashes" % ("SOAK SUMMARY" if final else "soak so far", done,
                                                                (time.time() - t0) / 3600, len(bad), crashes))
        if bad:
            say("  not OK:", " ".join("%s@%.0fs" % (r[1], r[0]) for r in bad[:30]))
        if mem:
            say("  memory: internal free %d kB first, %d last, %d least; PSRAM free %d kB first, %d last, %d least" % (
                mem[0][8], mem[-1][8], min(r[8] for r in mem), mem[0][10], mem[-1][10], min(r[10] for r in mem)))
        if trk:
            say("  slots after a round: MoQT tracks %d first, %d last, %d most; our streams %d most, the relay's %d most" % (
                trk[0][12], trk[-1][12], max(r[12] for r in trk), max(r[14] for r in trk), max(r[15] for r in trk)))
        per = {}
        for r in rows:
            per.setdefault(r[1], [0, 0])[0 if r[2] else 1] += 1
        say("  per scenario (OK/not):", " ".join("%s %d/%d" % (k, v[0], v[1]) for k, v in sorted(per.items())))

    while time.time() < end:
        name = rnd.choices(names, weights)[0]
        ok, crash = run(name)
        if crash:
            say("a crash: waiting for the doorbell to register again, then the soak goes on")
            t = time.time()
            while time.time() - t < 180 and not doorbell_state(t)[0]:
                time.sleep(2)
        rest = rnd.uniform(30, 120)
        time.sleep(rest)
        m = perf() or (None,) * 8
        # Tracks above the level after the first round: something of the
        # call was left.
        if base_tracks is None and m[4] is not None:
            base_tracks = m[4]
            say("  tracks after the first round: %d, the level for the soak" % base_tracks)
        elif m[4] is not None and base_tracks is not None and m[4] > base_tracks:
            say("  tracks %d after the round, %d after the first: something was left" % (m[4], base_tracks))
            ok = False
        rows.append((time.time() - t0, name, ok, crash,
                     *[run.last[k] for k in ("answers", "breaks", "desk_breaks", "session_ends")], *m))
        csv.write(",".join(str(x) for x in rows[-1]) + "\n")
        csv.flush()
        if time.time() >= next_summary:
            summary(False)
            next_summary += 3600
    summary(True)
    return [r for r in rows if not r[2]]


def main():
    if sys.argv[1:2] == ["--soak"]:
        hours = float(sys.argv[2])
        seed = int(sys.argv[4]) if sys.argv[3:4] == ["--seed"] else int(time.time()) % 100000
        names = None
    else:
        names = sys.argv[1:] or list(SCENARIOS)
    for n in names or []:
        if n not in SCENARIOS:
            sys.exit("no scenario %s; there are: %s" % (n, " ".join(SCENARIOS)))
    say("chaos run:", " ".join(names) if names else "soak",
        time.strftime("(started %Y-%m-%dT%H:%M:%SZ)", time.gmtime(t0)))
    t = time.time()                                      # the doorbell may register while the stack starts
    r = compose("up", "-d")
    if r.returncode:
        sys.exit("compose: " + r.stderr[-400:])
    compose("restart", "issuer", "fwservice", "testcall", "webrelay")
    say("stack up with the chaos proxy; waiting for the doorbell to register through it")
    type_line("x")
    while time.time() - t < 120 and not doorbell_state(t)[0]:
        time.sleep(1)
    if not doorbell_state(t)[0]:
        say("the doorbell did not register through the proxy")
    threading.Thread(target=desk, daemon=True).start()
    if os.environ.get("CALLPERF"):
        threading.Thread(target=call_perf, daemon=True).start()
    time.sleep(15)                                       # the desk logs in and hears the doorbell
    before = perf()
    say("memory before (internal free, lowest, PSRAM free, lowest, kB):", before)
    results = {}
    try:
        if names is None:
            bad = soak(hours, seed)
            results = {"soak": (not bad, False)}
            names = []
        for n in names:
            results[n] = run(n)
            if results[n][1]:
                say("a crash: the run stops")
                break
            time.sleep(5)
    finally:
        after = perf()
        say("memory after:", after)
        desk_stopping.set()
        subprocess.run(["docker", "rm", "-f", "desk-test"], capture_output=True)
        # The relay's log (its counters every minute, `streams_dropped` among
        # them) is gone once the stack is put back: kept, times in UTC.
        lr = compose("logs", "-t", "--no-color", "comrelay")
        with open(os.path.join(OUT, "relay.log"), "w") as f:
            f.write(lr.stdout)
        r = compose("up", "-d", "--remove-orphans", chaos=False)
        compose("restart", "issuer", "fwservice", "testcall", "webrelay", chaos=False)
        subprocess.run(["docker", "rm", "-f", "desk-test"], capture_output=True)   # one started meanwhile
        say("stack back as before" if r.returncode == 0 else "RESTORE FAILED: " + r.stderr[-300:])
    failed = [n for n, (ok, _) in results.items() if not ok]
    say("summary: %d of %d scenarios OK%s" % (len(results) - len(failed), len(results),
                                               "; failed: " + " ".join(failed) if failed else ""))
    if before and after:
        say("memory: internal free %d -> %d kB, PSRAM free %d -> %d kB" % (before[0], after[0], before[2], after[2]))
    sys.exit(1 if failed else 0)


main()
