// Fuzzing the desk page: its real app.js, moqt.js, voice.js
// and video.js in headless Chromium, with a fake WebTransport (fakewt.js)
// through which misbehaving doorbells bring everything a doorbell can send:
// signals with broken words, IDs and JSON, settings and status of the wrong
// shapes, voice datagrams and pictures of random bytes, cut and changed
// streams, dropped sessions, while random buttons are pressed.
//
// After each round a good doorbell rings and ends; the desk must show both.
// Fails on any error the page does not catch, a page that stops answering,
// or a ring that no longer shows. No relay, no doorbell: the NANO is not
// touched. The page logs in at the local web relay (its /log is not written).
//
//   tools/test/desk/run.sh fuzz-desk.mjs                    ROUNDS (200), OPS per round (60)
//   SEED=<n> ROUNDS=1 tools/test/desk/run.sh fuzz-desk.mjs  one round again
import { chromium } from 'playwright';
import { readFileSync } from 'node:fs';

const ROUNDS = Number(process.env.ROUNDS || 200);
const OPS = Number(process.env.OPS || 60);
const SEED0 = Number(process.env.SEED || Date.now() % 1000000);

// --- a seeded random source, so a round can be run again -------------------
let rs = 1;
const rnd = () => { rs = (rs + 0x6d2b79f5) | 0; let t = Math.imul(rs ^ (rs >>> 15), 1 | rs); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const int = (n) => Math.floor(rnd() * n);
const pick = (a) => a[int(a.length)];
const chance = (p) => rnd() < p;

// --- MoQT as a relay brings a doorbell's tracks to a desk ------------------
const enc = new TextEncoder();
const vi = (v) => {
  let n = 1;
  while (n < 8 && v >= 2 ** (7 * n)) n++;
  const out = new Uint8Array(n);
  let x = v;
  for (let i = n - 1; i >= 0; i--) { out[i] = x % 256; x = Math.floor(x / 256); }
  out[0] |= (0xff << (8 - (n - 1))) & 0xff;
  return out;
};
const cat = (parts) => { const o = new Uint8Array(parts.reduce((a, p) => a + p.length, 0)); let k = 0; for (const p of parts) { o.set(p, k); k += p.length; } return o; };
const str = (b) => cat([vi(b.length), typeof b === 'string' ? enc.encode(b) : b]);
const frame = (kind, p) => cat([vi(kind), new Uint8Array([p.length >> 8, p.length & 0xff]), p]);
const ns = (name) => { const f = name.split('/'); return cat([vi(f.length), ...f.map((x) => str(x))]); };
const bytes = (n) => { const b = new Uint8Array(n); for (let i = 0; i < n; i++) b[i] = int(256); return b; };

const hex8 = () => [...bytes(4)].map((x) => x.toString(16).padStart(2, '0')).join('');
const MEDIA = [
  '{"v":1,"send":{"audio":"opus/16000/1","video":"h264/1280x960/15"},"take":{"audio":["opus/48000/1"],"video":["jpeg/480x360/4"]}}',
  '{"v":1,"send":{"audio":"opus/16000/1"},"take":{"audio":"opus/48000/1"}}',
  '{}', 'null', '[]', '5', '"x"', 'true', '{"v":2}', '{"send":5,"take":null}', '{"send":{"audio":5,"video":{}}}',
  '{"send":{"video":"h264/x/y"}}', '{"send":{"video":"h264/99999999x99999999/0"}}', '{"take":[1,2,3]}',
  '{"send":{"audio":"' + 'a'.repeat(3000) + '"}}', '{"v":1,"send":{"audio":null,"video":null}}', '{"__proto__":{"x":1}}',
];
const STATUS = [
  '{"firmware":"2.7.11","setup":"p4-nano","relay":"relay.local","display":true,"camera":true,"button_state":"ok","test_failing":true,"test_last":{"why":"no answer","at":1764000000},"media":{"send":{"audio":"opus/16000/1","video":"h264/1280x960/15"},"take":{"audio":["opus/48000/1"],"video":["jpeg/480x360/4"]}}}',
  'null', '5', '"x"', '[]', '{}', '{"button_state":5}', '{"button_state":null}', '{"button_state":"fault: stuck"}',
  '{"test_failing":true,"test_last":null}', '{"test_failing":true,"test_last":{"why":5}}', '{"media":5}', '{"media":"x"}',
  '{"media":{"send":"x","take":7}}', '{"firmware":{"x":[]}}', '{"uptime_s":"x","ip":5}', '{' , '{"a":' + '['.repeat(500),
];
const SETTINGS = ['{"alias":"Front door","speaker":80,"mic_db":0}', 'null', '5', '[]', '{}', '{"alias":5}', '{"alias":{"x":1}}',
  '{"alias":null}', '{"firmware":"2.0.0"}', '{"firmware":5}', '{"alias":"' + '‮'.repeat(50) + '"}', 'x'];

// A good description, status or settings with one value swapped for one
// of another type: what a doorbell of another version or a broken one sends.
const ODD = [null, 5, -1, 1e308, 'x', '', true, [], {}, [5], [null], ['jpeg'], { x: 1 }, 'jpeg/1x1/1'];
function oddJson(good) {
  const o = JSON.parse(good);
  const paths = [];
  const walk = (v, path) => {
    paths.push(path);
    if (v && typeof v === 'object') for (const k of Object.keys(v)) walk(v[k], [...path, k]);
  };
  walk(o, []);
  for (let i = 0, n = 1 + int(2); i < n; i++) {
    const path = pick(paths);
    if (!path.length) return JSON.stringify(structuredClone(pick(ODD)));
    let at = o;
    for (const k of path.slice(0, -1)) { if (!at || typeof at !== 'object') break; at = at[k]; }
    if (at && typeof at === 'object') at[path[path.length - 1]] = structuredClone(pick(ODD));
  }
  return JSON.stringify(o);
}
const media = () => (chance(0.5) ? oddJson(MEDIA[0]) : pick(MEDIA));
const status = () => (chance(0.5) ? oddJson(STATUS[0]) : pick(STATUS));
const settings = () => (chance(0.5) ? oddJson(SETTINGS[0]) : pick(SETTINGS));

function signalText(call) {
  const id = chance(0.7) ? call : pick([hex8(), 'ZZZZZZZZ', '', '1', 'deadbeef00', '00000000']);
  switch (int(16)) {
    case 0: case 1: return `ring ${id}${chance(0.7) ? ' ' + media() : ''}`;
    case 2: return `answer ${id}${chance(0.5) ? ' ' + media() : ''}`;
    case 3: return `end ${id}`;
    case 4: return `alive ${int(100)}`;
    case 5: return `settings ${settings()}`;
    case 6: return `status ${status()}`;
    case 7: return `media ${media()}`;
    case 8: return pick(['test ok', 'test failed no answer', 'test failed ', 'test ', 'test missing 5 1']);
    case 9: return pick(['fault button stuck', 'fault button ', 'button ok', 'button learned', 'button ']);
    case 10: return pick(['', ' ', 'ring', 'ring  ', 'end', 'answer', '\0\0', 'ring\t' + id, 'RING ' + id]);
    case 11: return `${pick(['ring', 'answer', 'end'])} ${id} ${media()} ${media()}`;
    case 12: return `hello fw 2.7.11 ${hex8()} board p4-nano models 1`;
    case 13: return 'x'.repeat(int(5000));
    default: return null;                      // random bytes, not text
  }
}

// One doorbell as the fuzzer plays it: its tracks and their aliases.
function doorbell(k) {
  return { name: `xx/test/doorbell-fz${k}`, call: hex8(), alias: {}, group: 0 };
}

let reqId = 1;
function announce(d, base) {
  const alias = 100 + int(5000);
  d.alias[base] = alias;
  const name = `${base}.${int(4)}`;
  return { op: 'bidi', chunks: [frame(0x1d, cat([vi(reqId += 2), ns(d.name), str(name), vi(alias), vi(0)]))], fin: false };
}

function mutate(b) {
  b = new Uint8Array(b);
  const r = int(4);
  if (r === 0 && b.length) { for (let i = 0; i < 1 + int(4); i++) b[int(b.length)] = int(256); return b; }
  if (r === 1) return b.subarray(0, int(b.length + 1));
  if (r === 2) { const at = int(b.length + 1); return cat([b.subarray(0, at), bytes(1 + int(8)), b.subarray(at)]); }
  return cat([b, bytes(int(20))]);
}

function split(b) {
  if (b.length < 2 || chance(0.6)) return [b];
  const at = 1 + int(b.length - 1);
  return [b.subarray(0, at), b.subarray(at)];
}

function signalStream(d, base) {
  const objs = [];
  for (let i = 0, n = 1 + (chance(0.2) ? int(4) : 0); i < n; i++) {
    const t = signalText(d.call);
    objs.push(cat([vi(i === 0 ? 0 : int(3)), str(t === null ? bytes(int(64)) : enc.encode(t))]));
  }
  let b = cat([vi(0x30), vi(chance(0.9) ? d.alias[base] ?? int(9000) : int(9000)), vi(d.group++), ...objs]);
  if (chance(0.15)) b = mutate(b);
  return { op: 'uni', chunks: split(b), fin: chance(0.9) };
}

function videoStream(d) {
  const nal = chance(0.5) ? cat([new Uint8Array([0, 0, 0, 1, pick([0x67, 0x68, 0x65, 0x41, 0x06])]), bytes(int(400))]) : bytes(int(800));
  const props = cat([vi(6), vi(int(1e9))]);
  let b = cat([vi(0x31), vi(d.alias.video ?? int(9000)), vi(d.group++), vi(0), str(props), str(nal)]);
  if (chance(0.15)) b = mutate(b);
  return { op: 'uni', chunks: split(b), fin: chance(0.8) };
}

function datagram(d) {
  const payload = chance(0.5) ? new Uint8Array([0xf8, 0xff, 0xfe]) : bytes(int(200));
  let b = cat([vi(0x0f), vi(d.alias['audio-out'] ?? int(9000)), vi(d.group++), str(cat([vi(6), vi(int(1e9))])), payload]);
  if (chance(0.2)) b = mutate(b);
  return { op: 'dg', bytes: b };
}

function op(bells) {
  const d = pick(bells);
  const r = int(100);
  if (r < 8) return announce(d, pick(['out', 'out', 'video', 'audio-out', 'testcall', 'other']));
  if (r < 50) return signalStream(d, 'out');
  if (r < 53) return { ...signalStream(d, 'testcall'), chunks: [cat([vi(0x30), vi(d.alias.testcall ?? int(9000)), vi(d.group++), vi(0),
    str(pick(['test ok', 'test missing 1764000000 24', 'test bootloop 3 1764000000 sw', 'test bootloop over', 'test bootloop', 'test missing']))])] };
  if (r < 62) return videoStream(d);
  if (r < 74) return datagram(d);
  if (r < 77) return { op: 'uni', chunks: split(bytes(int(300))), fin: chance(0.5) };
  if (r < 79) return { op: 'bidi', chunks: [mutate(frame(pick([0x1d, 0x0b, 0x03, 0x05, 0x51, 0x99]), bytes(int(60))))], fin: chance(0.5) };
  if (r < 81) return { op: 'bidi', chunks: [frame(0x0b, cat([vi(2), vi(0), str('done')]))], fin: true };
  if (r < 82) return { op: 'drop' };
  if (r < 96) return { op: 'click', n: int(1000) };
  return { op: 'wait', ms: int(300) };
}

// --- the page --------------------------------------------------------------

const browser = await chromium.launch({ args: ['--autoplay-policy=no-user-gesture-required'] });
const page = await browser.newPage();
const errors = [];
page.on('pageerror', (e) => errors.push(`${e.message}\n${(e.stack || '').split('\n').slice(0, 4).join('\n')}`));
page.on('dialog', (dlg) => dlg.dismiss().catch(() => {}));
await page.route('**/log', (r) => r.fulfill({ status: 204, body: '' }));
await page.addInitScript({ content: readFileSync(new URL('./fakewt.js', import.meta.url), 'utf8') });
await page.goto('http://localhost:8080');
await page.fill('#password', process.env.DESK_PW || 'doorbell');
await page.click('#loginForm button[type=submit]');
await page.waitForFunction(() => window.__fz && window.__fz.requests > 0, null, { timeout: 15000 });

async function play(ops) {
  return page.evaluate(async (ops) => {
    const fz = window.__fz;
    for (const o of ops) {
      if (o.op === 'uni') fz.uni(o.chunks, o.fin);
      else if (o.op === 'bidi') fz.bidi(o.chunks, o.fin);
      else if (o.op === 'dg') fz.dg(o.bytes);
      else if (o.op === 'drop') fz.drop();
      else if (o.op === 'wait') await new Promise((r) => setTimeout(r, o.ms));
      else if (o.op === 'click') {
        const bs = [...document.querySelectorAll('#bells tbody button, #panel button')];
        if (bs.length) bs[o.n % bs.length].click();
      }
      await new Promise((r) => setTimeout(r, 0));
    }
  }, ops.map((o) => ({ ...o, chunks: o.chunks && o.chunks.map((c) => [...c]), bytes: o.bytes && [...o.bytes] })));
}

const rowOf = (name) => page.$$eval('#bells tbody tr', (t, n) => t.map((x) => x.innerText.replace(/\s+/g, ' ')).filter((x) => x.includes(n)).join(' | '), name);

async function within(ms, what, fn) {
  let timer;
  const t = new Promise((_, rej) => { timer = setTimeout(() => rej(new Error(`page does not answer: ${what}`)), ms); });
  try { return await Promise.race([fn(), t]); } finally { clearTimeout(timer); }
}

// The good doorbell: rings, the desk must show it; ends, the desk must too.
async function sentinel(round) {
  // after a dropped session the desk connects again (3 s), then sets up
  await page.waitForFunction(() => window.__fz.wt && !window.__fz.dropped, null, { timeout: 10000 });
  await page.waitForTimeout(300);
  const d = { name: 'xx/test/doorbell-sentinel', call: hex8(), alias: {}, group: 0 };
  const a = announce(d, 'out');
  const ring = { op: 'uni', chunks: [cat([vi(0x30), vi(d.alias.out), vi(0), vi(0), str(`ring ${d.call}`)])], fin: true };
  await play([a, { op: 'wait', ms: 100 }, ring]);
  for (let i = 0; i < 40 && !(await rowOf('sentinel')).includes('RINGING'); i++) await page.waitForTimeout(100);
  const r1 = await rowOf('sentinel');
  const end = { op: 'uni', chunks: [cat([vi(0x30), vi(d.alias.out), vi(1), vi(0), str(`end ${d.call}`)])], fin: true };
  await play([end]);
  for (let i = 0; i < 40 && (await rowOf('sentinel')).includes('RINGING'); i++) await page.waitForTimeout(100);
  const r2 = await rowOf('sentinel');
  if (!r1.includes('RINGING')) return `round ${round}: a good ring does not show (row: "${r1}")`;
  if (r2.includes('RINGING')) return `round ${round}: a good end does not show (row: "${r2}")`;
  return null;
}

let failed = 0;
const t0 = Date.now();
for (let round = 0; round < ROUNDS; round++) {
  const seed = SEED0 + round;
  rs = seed;
  const bells = [doorbell(0), doorbell(1), doorbell(2)];
  const ops = [];
  for (const d of bells) ops.push(announce(d, 'out'));
  for (let i = 0; i < OPS; i++) ops.push(op(bells));
  let why = null;
  try {
    await within(30000, 'playing a round', () => play(ops));
    await page.waitForTimeout(200);
    if (process.env.DEBUG) console.log(await page.$eval('#bells tbody', (b) => b.innerText.replace(/\s+/g, ' ').slice(0, 400)));
    why = await within(20000, 'the good ring', () => sentinel(round));
  } catch (e) {
    why = `round ${round}: ${e.message}`;
  }
  if (errors.length) why = `round ${round}: error not caught in the page:\n  ${errors.join('\n  ')}`;
  if (why) {
    failed++;
    console.log(`FAIL seed ${seed}: ${why}`);
    errors.length = 0;
    if (failed >= 5) break;
    await page.reload();                       // a clean desk for the next round
    await page.fill('#password', process.env.DESK_PW || 'doorbell');
    await page.click('#loginForm button[type=submit]');
    await page.waitForFunction(() => window.__fz && window.__fz.requests > 0, null, { timeout: 15000 });
  } else if (round % 20 === 19) {
    const fz = await page.evaluate(() => ({ s: window.__fz.sessions, r: window.__fz.requests, d: window.__fz.datagramsOut }));
    console.log(`${round + 1} rounds, ${((Date.now() - t0) / 1000).toFixed(0)} s, sessions ${fz.s}, desk requests ${fz.r}, its datagrams ${fz.d}`);
  }
}
console.log(failed ? `${failed} rounds failed (first seed ${SEED0})` : `${ROUNDS} rounds of ${OPS} actions, nothing found (seeds ${SEED0}..${SEED0 + ROUNDS - 1})`);
await browser.close();
process.exit(failed ? 1 : 0);
