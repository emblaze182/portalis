// MoQT draft 18 for the test web page, over WebTransport: the same subset
// and the same wire format as the doorbell's client (components/moqt), as
// daphnis's crates/moqt encodes it. The test web relay forwards every stream
// unchanged to the daphnis relay, so this talks to the daphnis relay end to end.

export const MSG = {
  SETUP: 0x2f00, GOAWAY: 0x10, SUBSCRIBE: 0x3, SUBSCRIBE_OK: 0x4,
  REQUEST_ERROR: 0x5, REQUEST_OK: 0x7, PUBLISH_DONE: 0xb, PUBLISH: 0x1d,
  SUBSCRIBE_TRACKS: 0x51,
};
export const ERR = { NOT_SUPPORTED: 0x3, UNINTERESTED: 0x20 };
const TRACK_ENDED = 0x2;
// Datagram objects (daphnis moqt-leg 7.2): type bits, and the LOC timestamp at
// 48 kHz as object property 0x06 (provisional), as the doorbell sends.
const DG = { PROPERTIES: 0x01, END_OF_GROUP: 0x02, ZERO_OBJECT_ID: 0x04, DEFAULT_PRIORITY: 0x08, STATUS: 0x20 };
export const PROP_TIMESTAMP = 0x06;
const OPT_IMPLEMENTATION = 0x07;
const OPT_CONNECT_COUNT = 0x3f02;
const PARAM_RENDEZVOUS = 0x04;
const RENDEZVOUS_MS = 2 ** 40;
const ERR_NOT_SUPPORTED = 0x3;

// --- vi64: the number of leading 1-bits gives the length ------------------

export function vi64(v) {
  if (!Number.isSafeInteger(v) || v < 0) throw new Error(`vi64 out of range: ${v}`);
  let n = 1;
  while (n < 8 && v >= 2 ** (7 * n)) n++;
  if (n === 8 && v >= 2 ** 56) {
    const out = new Uint8Array(9);
    out[0] = 0xff;
    let x = BigInt(v);
    for (let i = 8; i >= 1; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
    return out;
  }
  const out = new Uint8Array(n);
  let x = v;
  for (let i = n - 1; i >= 0; i--) { out[i] = x % 256; x = Math.floor(x / 256); }
  out[0] |= (0xff << (8 - (n - 1))) & 0xff;
  return out;
}

class Reader {
  constructor(bytes, pos = 0) { this.b = bytes; this.pos = pos; this.bad = false; }
  left() { return this.b.length - this.pos; }
  v() {
    if (this.pos >= this.b.length) { this.bad = true; return 0; }
    const b0 = this.b[this.pos];
    let n = 1;
    while (n < 9 && (b0 & (0x80 >> (n - 1)))) n++;
    if (this.pos + n > this.b.length) { this.bad = true; return 0; }
    let x = n === 9 ? 0 : b0 & (0xff >> n);
    for (let i = 1; i < n; i++) x = x * 256 + this.b[this.pos + i];
    this.pos += n;
    return x;
  }
  bytes(n) {
    if (this.pos + n > this.b.length) { this.bad = true; return new Uint8Array(0); }
    const out = this.b.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
}

function concat(parts) {
  const len = parts.reduce((a, p) => a + p.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

const enc = new TextEncoder();
const dec = new TextDecoder();
const prefixed = (bytes) => concat([vi64(bytes.length), bytes]);

// Frame: type, 16-bit length, payload.
function frame(kind, payload) {
  return concat([vi64(kind), new Uint8Array([payload.length >> 8, payload.length & 0xff]), payload]);
}

// A namespace from a name: its parts split at '/'.
export function namespace(name) {
  const fields = name.split('/');
  return concat([vi64(fields.length), ...fields.map((f) => prefixed(enc.encode(f)))]);
}

// Reads one stream, calling onChunk(buffer, fin) -> bytes used.
async function readStream(readable, onChunk) {
  const reader = readable.getReader();
  let buf = new Uint8Array(0);
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (value) buf = concat([buf, value]);
      const used = onChunk(buf, done);
      buf = buf.subarray(used);
      if (done) return;
    }
  } catch (e) {
    onChunk(buf, true, e);
  }
}

// Complete control messages in a buffer: calls onMessage(kind, Reader).
function parseMessages(buf, onMessage) {
  let pos = 0;
  while (pos < buf.length) {
    const r = new Reader(buf, pos);
    const kind = r.v();
    if (r.bad || r.left() < 2) break;
    const len = (buf[r.pos] << 8) | buf[r.pos + 1];
    r.pos += 2;
    if (r.left() < len) break;
    onMessage(kind, new Reader(buf.subarray(r.pos, r.pos + len)));
    pos = r.pos + len;
  }
  return pos;
}

function errorText(r) {
  const code = r.v();
  r.v(); // retry interval
  const reason = dec.decode(r.bytes(r.v()));
  return { code, reason };
}

function readNamespace(r) {
  const n = r.v();
  const fields = [];
  for (let i = 0; i < n && !r.bad; i++) fields.push(dec.decode(r.bytes(r.v())));
  return fields.join('/');
}

// A refused request: its code (ERR) and the relay's reason.
export class RequestError extends Error {
  constructor(code, reason) {
    super(`0x${code.toString(16)} ${reason}`);
    this.code = code;
  }
}

export class MoqSession {
  constructor(transport, log) {
    this.wt = transport;
    this.log = log;
    this.nextRequest = 0;
    this.byAlias = new Map(); // alias -> subscription
    this.onGoaway = null;
    // Tracks the relay brings us for a SUBSCRIBE_TRACKS: called with
    // { namespace, name, alias }, returns { onObject, onEnd } or null to refuse.
    this.onTrack = null;
    // Objects that arrive before the PUBLISH of their track (the relay sends
    // both at once; streams are not ordered against each other): kept 2 s.
    this.early = new Map(); // alias -> [{ t, deliver(track) }]
  }

  // SETUP on our own control stream; resolves when the relay's SETUP arrives.
  async setup(connectCount) {
    const ctrl = await this.wt.createUnidirectionalStream();
    this.ctrlWriter = ctrl.getWriter();
    const opts = concat([
      vi64(OPT_IMPLEMENTATION), prefixed(enc.encode('portalis-web')),
      vi64(OPT_CONNECT_COUNT - OPT_IMPLEMENTATION), vi64(connectCount),
    ]);
    await this.ctrlWriter.write(frame(MSG.SETUP, opts));
    const ready = new Promise((resolve) => { this.setupDone = resolve; });
    this.acceptUni();
    this.acceptBidi();
    this.acceptDatagrams();
    return ready;
  }

  async acceptUni() {
    const reader = this.wt.incomingUnidirectionalStreams.getReader();
    for (;;) {
      const { value, done } = await reader.read().catch(() => ({ done: true }));
      if (done) return;
      let kind = null;
      let sub = null;
      let header = null;
      readStream(value, (buf, fin) => {
        if (kind === null) {
          const r = new Reader(buf);
          const k = r.v();
          if (r.bad) return 0;
          kind = k === MSG.SETUP ? 'control' : (k & 0x10) ? 'subgroup' : 'other';
        }
        if (kind === 'control') {
          return parseMessages(buf, (k, r) => this.onControl(k, r));
        }
        if (kind !== 'subgroup') return buf.length;
        // Subgroup stream: header, then objects (as the doorbell parses them).
        let pos = 0;
        if (!header) {
          const r = new Reader(buf);
          const type = r.v();
          const alias = r.v();
          const group = r.v();
          if (((type & 0x06) >> 1) === 2) r.v();
          if (!(type & 0x20)) r.bytes(1);
          if (r.bad) return 0;
          header = { type, alias, group, props: (type & 0x01) !== 0, prev: -1 };
          sub = this.byAlias.get(alias);
          pos = r.pos;
        }
        for (;;) {
          const r = new Reader(buf, pos);
          if (!r.left()) break;
          const delta = r.v();
          let ts = null;
          if (header.props) {
            const props = new Reader(r.bytes(r.v()));
            let key = 0;
            while (props.left() && !props.bad) {
              key += props.v();
              if (key & 1) props.bytes(props.v());
              else { const v = props.v(); if (key === PROP_TIMESTAMP) ts = v; }
            }
          }
          const len = r.v();
          let payload = null;
          if (len === 0) r.v(); else payload = r.bytes(len);
          if (r.bad) break;
          const object = header.prev < 0 ? delta : header.prev + delta + 1;
          header.prev = object;
          if (!sub) sub = this.byAlias.get(header.alias);
          if (payload && sub && sub.onObject) sub.onObject(header.group, object, payload, ts);
          else if (payload && !sub) this.keepEarly(header.alias, (t) => t.onObject && t.onObject(header.group, object, payload, ts));
          pos = r.pos;
        }
        return pos;
      });
    }
  }

  // Requests the relay opens to us: PUBLISH of a track under our
  // SUBSCRIBE_TRACKS prefix is taken (REQUEST_OK, the stream stays open as
  // long as the track); anything else is refused.
  async acceptBidi() {
    const reader = this.wt.incomingBidirectionalStreams.getReader();
    for (;;) {
      const { value, done } = await reader.read().catch(() => ({ done: true }));
      if (done) return;
      const w = value.writable.getWriter();
      let track = null;
      const end = (why) => {
        if (!track || track.ended) return;
        track.ended = true;
        this.byAlias.delete(track.alias);
        if (track.onEnd) track.onEnd(why);
      };
      readStream(value.readable, (buf, fin) => {
        const used = parseMessages(buf, (k, r) => {
          if (k === MSG.PUBLISH && !track) {
            r.v(); // request id
            const namespace = readNamespace(r);
            const name = dec.decode(r.bytes(r.v()));
            const alias = r.v();
            const taken = !r.bad && this.onTrack ? this.onTrack({ namespace, name, alias }) : null;
            if (taken) {
              track = { ...taken, alias, ended: false };
              this.byAlias.set(alias, track);
              const early = this.early.get(alias) || [];
              this.early.delete(alias);
              for (const e of early) if (performance.now() - e.t < 2000) e.deliver(track);
              w.write(frame(MSG.REQUEST_OK, vi64(0))).catch(() => {});
            } else {
              const body = concat([vi64(ERR_NOT_SUPPORTED), vi64(0), prefixed(enc.encode('not wanted'))]);
              w.write(frame(MSG.REQUEST_ERROR, body)).then(() => w.close()).catch(() => {});
            }
          } else if (k === MSG.PUBLISH_DONE) {
            end('publisher done');
            w.close().catch(() => {});
          } else if (!track) {
            this.log(`relay request 0x${k.toString(16)} refused (not supported)`);
            const body = concat([vi64(ERR_NOT_SUPPORTED), vi64(0), prefixed(enc.encode('not supported'))]);
            w.write(frame(MSG.REQUEST_ERROR, body)).then(() => w.close()).catch(() => {});
          }
        });
        if (fin) end('ended by the relay');
        return used;
      });
    }
  }

  // One SUBSCRIBE_TRACKS for every track under a prefix: the relay brings
  // each one as a PUBLISH (onTrack). Resolves when the relay accepts.
  async subscribeTracks(prefix) {
    const id = this.nextRequest;
    this.nextRequest += 2;
    const stream = await this.wt.createBidirectionalStream();
    const w = stream.writable.getWriter();
    await w.write(frame(MSG.SUBSCRIBE_TRACKS, concat([vi64(id), namespace(prefix), vi64(0)])));
    return new Promise((resolve, reject) => {
      let settled = false;
      readStream(stream.readable, (buf, fin, err) => {
        const used = parseMessages(buf, (k, r) => {
          if (settled) return;
          settled = true;
          if (k === MSG.REQUEST_OK) resolve();
          else if (k === MSG.REQUEST_ERROR) { const e = errorText(r); reject(new RequestError(e.code, e.reason)); }
          else reject(new Error(`unexpected answer 0x${k.toString(16)}`));
        });
        if (fin && !settled) { settled = true; reject(new Error(err ? `${err}` : 'refused')); }
        return used;
      });
    });
  }

  // Datagram objects: routed by track alias to the track's onDatagram(group,
  // ts48, payload), for tracks the relay brought us (SUBSCRIBE_TRACKS).
  async acceptDatagrams() {
    // Room for bursts: Safari dropped about 3% of a continuous voice stream
    // with its default incoming queue.
    try { this.wt.datagrams.incomingHighWaterMark = 256; } catch { /* not supported */ }
    const reader = this.wt.datagrams.readable.getReader();
    for (;;) {
      const { value, done } = await reader.read().catch(() => ({ done: true }));
      if (done) return;
      const r = new Reader(value);
      const type = r.v();
      if (r.bad || !(type <= 0x0f || (type >= 0x20 && type <= 0x2f))) continue;
      const alias = r.v();
      const group = r.v();
      if (!(type & DG.ZERO_OBJECT_ID)) r.v();
      if (!(type & DG.DEFAULT_PRIORITY)) r.bytes(1);
      let ts = null;
      if (type & DG.PROPERTIES) {
        const props = new Reader(r.bytes(r.v()));
        let key = 0;
        while (props.left() && !props.bad) {
          key += props.v();
          if (key & 1) props.bytes(props.v());
          else { const v = props.v(); if (key === PROP_TIMESTAMP) ts = v; }
        }
      }
      if (r.bad || (type & DG.STATUS)) continue;
      const track = this.byAlias.get(alias);
      const payload = value.subarray(r.pos);
      if (track && track.onDatagram) track.onDatagram(group, ts, payload);
      else if (!track) this.keepEarly(alias, (t) => t.onDatagram && t.onDatagram(group, ts, payload));
    }
  }

  keepEarly(alias, deliver) {
    const list = this.early.get(alias) || [];
    if (list.length < 200) list.push({ t: performance.now(), deliver });
    this.early.set(alias, list);
  }

  // Safari has the newer datagrams.createWritable() and no
  // datagrams.writable; Chrome has both or only the older one.
  sendDatagram(bytes) {
    if (!this.dgWriter) {
      const d = this.wt.datagrams;
      const writable = typeof d.createWritable === 'function' ? d.createWritable() : d.writable;
      this.dgWriter = writable.getWriter();
    }
    return this.dgWriter.write(bytes);
  }

  onControl(kind, r) {
    if (kind === MSG.SETUP) {
      if (this.setupDone) { this.setupDone(); this.setupDone = null; }
    } else if (kind === MSG.GOAWAY) {
      this.log('GOAWAY from the relay');
      if (this.onGoaway) this.onGoaway();
    } else {
      this.log(`control message 0x${kind.toString(16)} ignored`);
    }
  }

  // A SUBSCRIBE on its own request stream. With rendezvous, the relay holds
  // it until a publisher appears. Callbacks: onOk(alias), onObject(group,
  // object, payload), onEnd(reason) when it is refused or the publisher left.
  async subscribe(ns, name, { rendezvous = false, onOk, onObject, onEnd }) {
    const id = this.nextRequest;
    this.nextRequest += 2;
    const params = rendezvous ? concat([vi64(1), vi64(PARAM_RENDEZVOUS), vi64(RENDEZVOUS_MS)]) : vi64(0);
    const body = concat([vi64(id), namespace(ns), prefixed(enc.encode(name)), params]);
    const stream = await this.wt.createBidirectionalStream();
    const w = stream.writable.getWriter();
    await w.write(frame(MSG.SUBSCRIBE, body));
    const sub = { onObject, alias: null, ended: false };
    const end = (why) => {
      if (sub.ended) return;
      sub.ended = true;
      if (sub.alias !== null) this.byAlias.delete(sub.alias);
      if (onEnd) onEnd(why);
    };
    readStream(stream.readable, (buf, fin, err) => {
      const used = parseMessages(buf, (k, mr) => {
        if (k === MSG.SUBSCRIBE_OK) {
          sub.alias = mr.v();
          this.byAlias.set(sub.alias, sub);
          if (onOk) onOk(sub.alias);
        } else if (k === MSG.REQUEST_ERROR) {
          const e = errorText(mr);
          end(`refused: 0x${e.code.toString(16)} ${e.reason}`);
        } else if (k === MSG.PUBLISH_DONE) {
          end('publisher left');
        }
      });
      if (fin) end(err ? `stream error: ${err}` : 'ended by the relay');
      return used;
    });
    sub.cancel = () => w.close().catch(() => {});
    return sub;
  }

  // A PUBLISH on its own request stream; resolves on REQUEST_OK, rejects on
  // REQUEST_ERROR. The publication's send(bytes) puts each object in its own
  // group on its own subgroup stream, as the doorbell does.
  async publish(ns, name, alias, { onEnd } = {}) {
    const id = this.nextRequest;
    this.nextRequest += 2;
    const body = concat([vi64(id), namespace(ns), prefixed(enc.encode(name)), vi64(alias), vi64(0)]);
    const stream = await this.wt.createBidirectionalStream();
    const w = stream.writable.getWriter();
    await w.write(frame(MSG.PUBLISH, body));
    const pub = { alias, group: 0, live: false };
    return new Promise((resolve, reject) => {
      let settled = false;
      readStream(stream.readable, (buf, fin, err) => {
        const used = parseMessages(buf, (k, mr) => {
          if (k === MSG.REQUEST_OK && !settled) {
            settled = true;
            pub.live = true;
            resolve(pub);
          } else if (k === MSG.REQUEST_ERROR && !settled) {
            settled = true;
            const e = errorText(mr);
            reject(new RequestError(e.code, e.reason));
          } else if (k === MSG.PUBLISH_DONE || k === MSG.REQUEST_ERROR) {
            pub.live = false;
            if (onEnd) onEnd('subscriber left');
          }
        });
        if (fin) {
          const was = pub.live;
          pub.live = false;
          if (!settled) { settled = true; reject(new Error(err ? `${err}` : 'request stream ended')); }
          else if (was && onEnd) onEnd('ended by the relay');
        }
        return used;
      });
      // One object per group as a datagram, with its timestamp (48 kHz).
      pub.sendDatagram = (group, ts48, payload) => {
        const props = concat([vi64(PROP_TIMESTAMP), vi64(ts48)]);
        const type = DG.PROPERTIES | DG.END_OF_GROUP | DG.ZERO_OBJECT_ID | DG.DEFAULT_PRIORITY;
        return this.sendDatagram(concat([vi64(type), vi64(alias), vi64(group), prefixed(props), payload]));
      };
      pub.send = async (payload) => {
        const s = await this.wt.createUnidirectionalStream();
        const sw = s.getWriter();
        // ALWAYS 0x10 | END_OF_GROUP 0x08 | DEFAULT_PRIORITY 0x20 | FIRST_OBJECT 0x40
        await sw.write(concat([vi64(0x78), vi64(alias), vi64(pub.group++), vi64(0), vi64(payload.length), payload]));
        await sw.close();
      };
      // Ends the publication: PUBLISH_DONE with the number of streams sent,
      // so the relay delivers them all; the doorbell then waits again.
      pub.done = async () => {
        if (pub.closed) return;
        pub.closed = true;
        pub.live = false;
        const body = concat([vi64(TRACK_ENDED), vi64(pub.group), prefixed(enc.encode('call over'))]);
        await w.write(frame(MSG.PUBLISH_DONE, body)).catch(() => {});
        await w.close().catch(() => {});
      };
    });
  }
}
