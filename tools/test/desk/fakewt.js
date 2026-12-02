// Put into the desk page before its own code (fuzz-desk.mjs): a WebTransport
// that goes nowhere. It plays the relay towards the desk (SETUP, it accepts
// every request) and lets the test bring tracks, objects and datagrams in
// as a doorbell would, through window.__fz. The desk's own moqt.js and
// app.js read them as they would from the network.
(() => {
  const vi = (v) => {
    let n = 1;
    while (n < 8 && v >= 2 ** (7 * n)) n++;
    const out = new Uint8Array(n);
    let x = v;
    for (let i = n - 1; i >= 0; i--) { out[i] = x % 256; x = Math.floor(x / 256); }
    out[0] |= (0xff << (8 - (n - 1))) & 0xff;
    return out;
  };
  const cat = (parts) => {
    const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0));
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  };
  const frame = (kind, payload) => cat([vi(kind), new Uint8Array([payload.length >> 8, payload.length & 0xff]), payload]);
  const readVi = (b) => {
    if (!b.length) return -1;
    let n = 1;
    while (n < 9 && (b[0] & (0x80 >> (n - 1)))) n++;
    let x = b[0] & (0xff >> n);
    for (let i = 1; i < n && i < b.length; i++) x = x * 256 + b[i];
    return x;
  };

  const fz = { sessions: 0, requests: 0, datagramsOut: 0, streamsOut: 0, nextAlias: 1000 };
  window.__fz = fz;

  class FakeWebTransport {
    constructor(url) {
      fz.sessions++;
      fz.dropped = false;
      this.ready = Promise.resolve();
      this.closed = new Promise((resolve) => { this.closeNow = resolve; });
      this.incomingUnidirectionalStreams = new ReadableStream({ start: (c) => { this.unis = c; } });
      this.incomingBidirectionalStreams = new ReadableStream({ start: (c) => { this.bidis = c; } });
      const dg = new ReadableStream({ start: (c) => { this.dgs = c; } });
      this.datagrams = {
        readable: dg,
        writable: new WritableStream({ write: () => { fz.datagramsOut++; } }),
        incomingHighWaterMark: 1,
      };
      fz.wt = this;
      // The relay's SETUP, on its control stream.
      setTimeout(() => fz.uni([frame(0x2f00, new Uint8Array(0))], false), 0);
    }

    async createUnidirectionalStream() {
      fz.streamsOut++;
      return new WritableStream({ write: () => {} });
    }

    // A request of the desk's: accepted as the relay would.
    async createBidirectionalStream() {
      let ctl;
      const readable = new ReadableStream({ start: (c) => { ctl = c; } });
      const writable = new WritableStream({
        write: (b) => {
          fz.requests++;
          const kind = readVi(b);
          try {
            if (kind === 0x51 || kind === 0x1d) ctl.enqueue(frame(0x07, vi(0)));          // REQUEST_OK
            else if (kind === 0x03) ctl.enqueue(frame(0x04, vi(fz.nextAlias++)));       // SUBSCRIBE_OK
          } catch { /* closed */ }
        },
        close: () => { try { ctl.close(); } catch { /* closed */ } },
      });
      return { readable, writable };
    }

    close(info) {
      this.closeNow(info || { closeCode: 0, reason: 'closed' });
    }
  }
  window.WebTransport = FakeWebTransport;

  const stream = (chunks, fin) => new ReadableStream({
    start(c) { for (const ch of chunks) c.enqueue(new Uint8Array(ch)); if (fin) c.close(); },
  });
  // A unidirectional stream from the relay: chunks, then FIN or left open.
  fz.uni = (chunks, fin) => { try { fz.wt.unis.enqueue(stream(chunks, fin)); } catch { /* session gone */ } };
  // A request from the relay (PUBLISH of a doorbell's track); what the desk
  // answers is counted.
  fz.bidi = (chunks, fin) => {
    const writable = new WritableStream({ write: () => { fz.requests++; } });
    try { fz.wt.bidis.enqueue({ readable: stream(chunks, fin), writable }); } catch { /* session gone */ }
  };
  fz.dg = (bytes) => { try { fz.wt.dgs.enqueue(new Uint8Array(bytes)); } catch { /* session gone */ } };
  fz.drop = () => { fz.dropped = true; try { fz.wt.close({ closeCode: 0, reason: 'fuzz: session dropped' }); } catch { /* gone */ } };
})();
