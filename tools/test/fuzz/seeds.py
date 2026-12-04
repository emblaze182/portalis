#!/usr/bin/env python3
"""Starting inputs for the fuzz harnesses (run in the fuzz container).

   python3 seeds.py OUT_DIR

Writes OUT_DIR/ca.der (a test issuer made here with openssl, never a real
one) and OUT_DIR/seeds/<target>/*: inputs in the harnesses' record format
(fz_common.h) that take each harness through a good run: a relay's whole
handshake, the MoQT setup, signals, media and a firmware fetch. The fuzzer
starts from these and changes them.
"""
import os
import struct
import subprocess
import sys

out = sys.argv[1]
seeds = os.path.join(out, "seeds")
NAME = "relay.fuzz.relay-net"


def run(*args):
    subprocess.run(args, check=True, cwd=out, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def certs():
    run("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "ca.key")
    run("openssl", "req", "-x509", "-new", "-key", "ca.key", "-subj", "/CN=fuzz issuer", "-days", "7300",
        "-sha256", "-out", "ca.pem")
    run("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "srv.key")
    run("openssl", "req", "-new", "-key", "srv.key", "-subj", "/CN=" + NAME, "-out", "srv.csr")
    with open(os.path.join(out, "srv.ext"), "w") as f:
        f.write("subjectAltName=DNS:%s\n" % NAME)
    run("openssl", "x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
        "-days", "7300", "-sha256", "-extfile", "srv.ext", "-out", "srv.pem")
    run("openssl", "x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der")
    run("openssl", "x509", "-in", "srv.pem", "-outform", "DER", "-out", "srv.der")
    return open(os.path.join(out, "srv.der"), "rb").read()


def rec(kind, data):
    return bytes([kind]) + struct.pack(">H", len(data)) + data


def save(target, name, data):
    d = os.path.join(seeds, target)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "wb") as f:
        f.write(data)


# --- TLS -------------------------------------------------------------------

def u8(n): return bytes([n])
def u16(n): return struct.pack(">H", n)
def u24(n): return struct.pack(">I", n)[1:]
def vec1(b): return u8(len(b)) + b
def vec2(b): return u16(len(b)) + b
def vec3(b): return u24(len(b)) + b
def hs(t, body): return u8(t) + u24(len(body)) + body
def ext(t, body): return u16(t) + vec2(body)


def qv(v):
    """QUIC variable-length integer (RFC 9000 16)."""
    if v < 0x40: return u8(v)
    if v < 0x4000: return u16(0x4000 | v)
    if v < 0x40000000: return struct.pack(">I", 0x80000000 | v)
    return struct.pack(">Q", 0xC000000000000000 | v)


def transport_params():
    p = b""
    for pid, val in ((0x01, 30000), (0x04, 1 << 20), (0x05, 1 << 18), (0x06, 1 << 18), (0x07, 1 << 18),
                     (0x08, 16), (0x09, 16), (0x0b, 25), (0x20, 1452)):
        v = qv(val)
        p += qv(pid) + qv(len(v)) + v
    p += qv(0x00) + qv(8) + b"\x5a" * 8        # original_destination_connection_id: ours
    p += qv(0x0f) + qv(8) + b"\x11" * 8        # initial_source_connection_id: the harness's
    return p


def server_flight(cert, with_cr=False):
    sh = hs(2, u16(0x0303) + bytes(range(32)) + vec1(b"") + u16(0x1301) + u8(0) +
            vec2(ext(43, u16(0x0304)) + ext(51, u16(0x0017) + vec2(b"\x04" + b"\x42" * 64))))
    ee = hs(8, vec2(ext(16, vec2(vec1(b"moqt-18"))) + ext(0x39, transport_params())))
    cr = hs(13, vec1(b"") + vec2(ext(13, vec2(u16(0x0403) + u16(0x0804))))) if with_cr else b""
    ct = hs(11, vec1(b"") + vec3(vec3(cert) + vec2(b"")))
    sig = b"\x30\x44\x02\x20" + b"\x11" * 32 + b"\x02\x20" + b"\x22" * 32
    cv = hs(15, u16(0x0403) + vec2(sig))
    fin = hs(20, b"\x00" * 32)
    nst = hs(4, struct.pack(">II", 86400, 12345) + vec1(b"\x00") + vec2(b"T" * 64) + vec2(b""))
    return sh, ee + cr + ct + cv + fin, nst


# --- MoQT --------------------------------------------------------------------

def mv(v):
    """MoQT variable-length integer as moq_vi64_put writes it."""
    limits = (0x7F, 0x3FFF, 0x1FFFFF, 0x0FFFFFFF, 0x7FFFFFFFF, 0x3FFFFFFFFFF, 0x1FFFFFFFFFFFF, 0xFFFFFFFFFFFFFF)
    n = next((i + 1 for i, top in enumerate(limits) if v <= top), 9)
    if n == 9:
        return b"\xff" + struct.pack(">Q", v)
    b = bytearray(v.to_bytes(n, "big"))
    b[0] |= (0xFF << (8 - (n - 1))) & 0xFF
    return bytes(b)


def msg(kind, payload): return mv(kind) + u16(len(payload)) + payload
def mstr(s): return mv(len(s)) + s


def stream(sid, data, fin=False): return rec(0, bytes([sid, 1 if fin else 0]) + data)
def tick(n=1): return rec(2, bytes([n]))
def act(n, extra=b""): return rec(3, bytes([n]) + extra)


def moq_session(setup=b""):
    s = b""
    s += stream(3, msg(0x2F00, setup))                        # the relay's SETUP
    s += stream(4, msg(0x04, mv(9)))                          # SUBSCRIBE_OK for the incoming signals
    s += tick(11)                                             # media subscriptions go out
    s += stream(8, msg(0x04, mv(10)))                         # voice: alias 10
    s += stream(12, msg(0x04, mv(11)))                        # pictures: alias 11
    s += stream(0, msg(0x07, b""))                            # REQUEST_OK for our publish
    s += stream(7, b"\x30" + mv(9) + mv(1) + mv(0) + mstr(b"ring 1a2b3c4d") + mv(0) + mstr(b"end 1a2b3c4d"), True)
    dg = mv(0x0F) + mv(10) + mv(5) + mstr(mv(6) + mv(48000)) + b"\xf8\xff\xfe"
    s += rec(1, dg)
    s += stream(11, b"\x30" + mv(11) + mv(2) + mv(0) + mv(300) + b"J" * 120)
    s += stream(11, b"J" * 180, True)
    s += act(1, b"opus")                                      # our voice out
    s += act(2) + act(3) + act(4)                             # a picture group
    s += act(7)                                               # firmware fetch, request 8
    s += stream(16, msg(0x18, b""), True)                     # FETCH_OK
    s += stream(15, mv(0x05) + mv(8) + mv(0x0C) + mv(0) + mv(0) + mv(100) + b"F" * 100 +
                mv(0x04) + mv(0) + mv(50) + b"G" * 50, True)
    s += stream(1, msg(0x03, b"anything"))                    # a request from the relay: refused
    s += stream(3, msg(0x3F10, b"\x00" + mv(5000)))           # REACH: cut off
    s += stream(3, msg(0x10, mstr(b"moqt://other") + mv(1000)))   # GOAWAY
    s += stream(12, msg(0x05, mv(4) + mv(0) + mstr(b"gone")))     # REQUEST_ERROR
    s += stream(4, msg(0x0B, mv(2) + mv(0) + mstr(b"done")))      # PUBLISH_DONE
    s += tick(20)
    return s


def moq_slow_desk():
    """A desk's signals on a slow line: one before SUBSCRIBE_OK, the last after
    the PUBLISH_DONE that counts it; the next desk's early too; then a desk
    whose counted streams never come."""
    s = b""
    s += stream(3, msg(0x2F00, b""))
    s += stream(7, b"\x30" + mv(9) + mv(0) + mv(0) + mstr(b"ringing 1a2b3c4d"), True)   # held
    s += stream(4, msg(0x04, mv(9)))                          # SUBSCRIBE_OK: the held one read
    s += stream(11, b"\x30" + mv(9) + mv(1) + mv(0) + mstr(b"answer 1a2b3c4d"), True)
    s += stream(4, msg(0x0B, mv(2) + mv(3) + mstr(b"done")), True)   # 3 streams counted, 2 here
    s += stream(15, b"\x30" + mv(9) + mv(2))                  # the third: its header,
    s += stream(15, mv(0) + mstr(b"end 1a2b3c4d"), True)      # then its signal; the desk leaves
    s += stream(19, b"\x30" + mv(14) + mv(0) + mv(0) + mstr(b"ringing 5e6f7a8b"), True)  # the next desk's, held
    s += stream(8, msg(0x04, mv(14)))                         # its SUBSCRIBE_OK (request 8)
    s += stream(8, msg(0x0B, mv(2) + mv(9) + mstr(b"done")), True)   # 9 counted, 1 here
    s += tick(25)                                             # 2.5 s: counted gone
    s += stream(23, b"\x30" + mv(14) + mv(1) + mv(0) + mstr(b"end 5e6f7a8b"), True)    # logged, not taken
    s += tick(120)
    return s


def moq_directors(refused=False):
    """A core relay's `.relay/directors`: the list, then none left; or refused."""
    s = b""
    s += stream(3, msg(0x2F00, b""))
    s += stream(4, msg(0x04, mv(9)))
    s += tick(11)                                             # voice 8, pictures 12
    s += act(9)                                               # .relay/directors, request 16
    if refused:
        s += stream(16, msg(0x05, mv(0x10) + mv(0) + mstr(b"no directors known")))
        s += tick(20) + act(9)                                # not asked again by itself; asked anew
        return s
    s += stream(16, msg(0x04, mv(12)))                        # SUBSCRIBE_OK, alias 12
    lst = (b'{"directors":[{"address":"203.0.113.2:17443","address6":"[2001:db8::2]:17443",'
           b'"name":"d1.director.relay-net"}]}')
    s += stream(19, b"\x30" + mv(12) + mv(0) + mv(0) + mstr(lst), True)      # group 0: the list whole
    s += stream(23, b"\x30" + mv(12) + mv(1) + mv(0) + mv(len(lst)) + lst[:50])  # group 1: in two pieces
    s += stream(23, lst[50:], True)
    s += stream(27, b"\x30" + mv(12) + mv(2) + mv(0) + mstr(b'{"directors":[]}'), True)  # none left
    s += stream(16, msg(0x0B, mv(2) + mv(0) + mstr(b"done")))     # PUBLISH_DONE: not asked again
    s += tick(20)
    return s


# --- QUIC --------------------------------------------------------------------

def quic_session(cert, with_cr=False, close=False):
    sh, flight, nst = server_flight(cert, with_cr)
    ack0 = b"\x02" + qv(0) + qv(0) + qv(0) + qv(0)            # ACK of the client's packet 0
    s = rec(0, ack0 + b"\x06" + qv(0) + qv(len(sh)) + sh)
    s += rec(1, b"\x06" + qv(0) + qv(len(flight)) + flight)
    setup = msg(0x2F00, b"")
    app = b"\x1e"                                             # HANDSHAKE_DONE
    app += b"\x06" + qv(0) + qv(len(nst)) + nst               # CRYPTO: a ticket
    app += b"\x0f" + qv(3) + qv(0) + qv(len(setup)) + setup   # STREAM 3, offset, length, FIN
    app += b"\x10" + qv(1 << 21)                              # MAX_DATA
    app += b"\x12" + qv(32) + b"\x13" + qv(32)                # MAX_STREAMS
    app += b"\x18" + qv(1) + qv(0) + u8(8) + b"\x22" * 8 + b"\x33" * 16   # NEW_CONNECTION_ID
    app += b"\x31" + qv(5) + b"hello"                         # DATAGRAM with length
    app += b"\x07" + qv(4) + b"tokn"                          # NEW_TOKEN
    app += b"\x01"                                            # PING
    s += rec(2, app)
    s += rec(6, b"\x00") + rec(6, b"\x02" + b"x" * 40) + rec(6, b"\x03" + b"d" * 30)
    s += rec(5, b"\x00\x30")
    s += rec(2, b"\x02" + qv(2) + qv(0) + qv(0) + qv(2) + b"\x0b" + qv(1) + qv(0) + qv(4) + b"pong")
    s += rec(3, b"\x01")                                      # a key update
    s += rec(2, b"\x15" + qv(0) + b"\x04" + qv(0) + qv(1) + qv(0) + b"\x05" + qv(0) + qv(2))
    s += rec(5, b"\x07\xd0")
    if close:
        s += rec(2, b"\x1c" + qv(0x0a) + qv(0) + qv(3) + b"bye")
    return s


def main():
    os.makedirs(seeds, exist_ok=True)
    cert = certs()
    save("x509", "server", cert)
    save("x509", "issuer", open(os.path.join(out, "ca.der"), "rb").read())
    for i, cr in enumerate((False, True)):
        sh, flight, nst = server_flight(cert, cr)
        t = rec(0, sh)
        # the flight one message per record, then as one
        p = 0
        while p < len(flight):
            n = 4 + int.from_bytes(flight[p + 1:p + 4], "big")
            t += rec(1, flight[p:p + n])
            p += n
        save("tls", "handshake-%d" % i, t + rec(2, nst))
        save("tls", "flight-whole-%d" % i, rec(0, sh) + rec(1, flight) + rec(2, nst))
    save("quic", "session", quic_session(cert))
    save("quic", "session-cr", quic_session(cert, True))
    save("quic", "session-close", quic_session(cert, False, True))
    save("moq", "session", moq_session())
    save("moq", "session-move", b"\x80" + moq_session()[1:])
    save("moq", "slow-desk", moq_slow_desk())
    save("moq", "directors", moq_directors())
    save("moq", "directors-refused", moq_directors(refused=True))
    # SETUP options, delta-coded types: implementation (bytes), cores, time.
    save("moq", "session-time", moq_session(mv(0x07) + mstr(b"daphnis") + mv(0x3F0C - 0x07) + mv(4) +
                                            mv(2) + mv(1764590400123)))
    answer = (b'{"version":1,"valid_for":3600,'
              b'"first":{"address":"203.0.113.10:17443","address6":"[2001:db8::a]:17443",'
              b'"name":"c1.core-relay.relay-net","core":2},'
              b'"second":{"address":"203.0.113.11:17443","name":"c2.core-relay.relay-net"},'
              b'"failover":[{"address6":"[2001:db8::c]:17443","name":"k1.relay.relay-net"}],'
              b'"enroll":{"address":"198.51.100.50:17443","name":"e1.enroll.relay-net"},'
              b'"directors":[{"address":"203.0.113.2:17443","name":"d1.director.relay-net"}],'
              b'"time":1764590400123}')
    save("director", "answer", answer)
    save("director", "goaway", b"moqt://[2001:db8::2]:17443?n=c2.core-relay.relay-net&c=3")
    save("director", "goaway-v4", b"moqt://203.0.113.5:17444?x=1&n=bad&n=k1.relay.relay-net")
    save("director", "list", b'{"directors":[{"address":"203.0.113.2:17443","address6":"[2001:db8::2]:17443",'
                             b'"name":"d1.director.relay-net"}]}')


main()
