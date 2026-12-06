// The test desk: logs in at the test web relay, connects over WebTransport
// (forwarded to the daphnis relay) and serves many doorbells:
//
// - Hearing: one SUBSCRIBE_TRACKS for the prefix `xx/test`. A doorbell
//   publishes its outgoing track (`out.<session>`) only when it has
//   something to say; the relay brings that track here. Nothing is open per idle doorbell.
// - Reaching: a PUBLISH of `<doorbell>/in` only for the length of a call,
//   a callback or a check, then PUBLISH_DONE. Only one publisher per track
//   is allowed, so whichever desk claims the track first owns the call;
//   the others see it taken.
//
// Signals, the same wording as the doorbell's main/app_signal.h:
//   doorbell -> desk   ring <call>, answer <call>, end <call>, alive <n>
//   desk -> doorbell   ringing <call>, answer <call>, call <call>, end <call>
// `ring`, `answer` and `call` may carry a media description after the call
// ID; `get media` asks for it without a call.

import { MoqSession, ERR } from './moqt.js';
import { Voice } from './voice.js';
import { VideoView } from './video.js';
import { Webcam } from './webcam.js';

const PREFIX = 'xx/test';
const CALLBACK_WAIT_MS = 10000;   // no `answer` to a callback in this time: give up
const ELSEWHERE_MS = 15000;       // a ring another desk took: shown this long
const RING_SILENT_MS = 15000;     // no ring repeat (every 10 s) this long: the doorbell is gone
const ANSWER_WAIT_MS = 4000;      // our answer not confirmed by the doorbell this long: no response
const ANSWER_AGAIN_MS = 2000;     // not confirmed after this long: `answer` sent once more
const VOICE_SILENT_MS = 11000;     // in a call, no voice packet from the doorbell this long: it is gone
const GONE_WAIT_MS = 5000;
const RECONNECT_MS = [3000, 3000, 5000, 10000, 20000, 30000];   // waits between tries, by failures so far        // its signals ended: this long for them to come back (a new connection)

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const dec = new TextDecoder();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// What this desk sends and takes in a call:
// Opus from the browser, the operator's pictures as JPEG; it decodes
// the doorbell's H.264 with WebCodecs.
const DESK_MEDIA = { v: 1,
  send: { audio: 'opus/48000/1', video: 'jpeg/480x360/4' },
  take: { audio: ['opus/48000/1'], video: ['avc1.42E01F/1920x1080/30'] } };

// What a doorbell sends as JSON is taken only as an object (`settings
// null` or a number broke the page); else null.
function jsonObject(text) {
  try {
    const o = JSON.parse(text);
    return o && typeof o === 'object' && !Array.isArray(o) ? o : null;
  } catch { return null; }
}

// A media description kept to the shape this page reads:
// `send` codecs as strings, `take` codecs as lists of strings; anything of
// another type is left out, so no reader below meets a number or a null.
function cleanMedia(m) {
  if (!m || typeof m !== 'object' || Array.isArray(m)) return null;
  const obj = (x) => (x && typeof x === 'object' && !Array.isArray(x) ? x : {});
  const one = (x) => (typeof x === 'string' ? x : undefined);
  const list = (x) => (Array.isArray(x) ? x.filter((f) => typeof f === 'string') : []);
  const send = obj(m.send), take = obj(m.take);
  return { v: m.v, send: { audio: one(send.audio), video: one(send.video) },
    take: { audio: list(take.audio), video: list(take.video) } };
}

// The description after `<word> <call>`, or null (an older doorbell).
function mediaOf(text) {
  const i = text.indexOf('{');
  return i < 0 ? null : cleanMedia(jsonObject(text.slice(i)));
}

// Its channels in words, for the row and the call.
function channelsText(m) {
  if (!m) return '';
  const send = m.send || {}, take = m.take || {};
  const parts = [];
  if (!send.video) parts.push('voice only');
  if (!(take.video || []).length) parts.push('no screen');
  return parts.join(', ');
}

// Does the doorbell take our pictures? A doorbell that did not say does.
function takesPictures(d) {
  const m = d.media;
  return !m || ((m.take || {}).video || []).some((f) => f.startsWith('jpeg'));
}

const newCallId = () => Array.from(crypto.getRandomValues(new Uint8Array(4)), (b) => b.toString(16).padStart(2, '0')).join('');

let login = null;
// The page's one AudioContext, made at the login click: Safari plays nothing
// from a context that was not started by a click. Every click resumes
// it, in case the browser suspended it.
let audioCtx = null;
function unlockAudio() {
  if (!audioCtx) {
    try { audioCtx = new AudioContext(); } catch { return; }
    // Safari pauses ("interrupted", "suspended") the audio when the page is
    // hidden or another app takes the sound; try to resume, else ask for a
    // click.
    audioCtx.addEventListener('statechange', () => {
      const paused = audioCtx.state !== 'running';
      $('soundPaused').classList.toggle('hidden', !paused);
      if (paused) audioCtx.resume().catch(() => {});
    });
  }
  audioCtx.resume().then(() => $('soundPaused').classList.add('hidden')).catch(() => {});
}
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && audioCtx) audioCtx.resume().catch(() => {});
});
addEventListener('click', unlockAudio, true);
let session = null;
let transport = null;
let nextAlias = 1;
let monitor = false;      // a monitor desk: watches and listens, never rings or answers

// Voice lines and errors also go to the web relay's log (debug).
function report(text) {
  fetch('/log', { method: 'POST', body: text }).catch(() => {});
}

function log(text, kind = '') {
  if (kind === 'err' || text.startsWith('voice:') || text.startsWith('webcam:')) report(text);
  const line = document.createElement('div');
  if (kind) line.className = kind;
  const t = document.createElement('time');
  t.textContent = new Date().toLocaleTimeString();
  line.append(t, text);
  const box = $('log');
  box.append(line);
  while (box.childElementCount > 500) box.firstElementChild.remove();
  box.scrollTop = box.scrollHeight;
}

function state(id, cls, text) {
  const el = $(id);
  el.className = `state ${cls}`;
  el.textContent = text;
}

// --- doorbells ----------------------------------------------------------------
//
// state: 'seen' | 'online' | 'offline' | 'busy' | 'ringing' | 'elsewhere' |
//        'calling' | 'talking'

const bells = new Map();

function bell(name) {
  let d = bells.get(name);
  if (!d) {
    d = { name, state: 'seen', call: null, pub: null, timer: null, note: '' };
    bells.set(name, d);
  }
  return d;
}

const LABEL = {
  seen: 'heard', online: 'online', offline: 'offline', busy: 'busy at another desk',
  ringing: 'RINGING', elsewhere: 'ring taken by another desk', calling: 'calling back...',
  talking: 'IN CALL',
};

// The table is updated in place: rebuilding it every second during a
// call replaced the End button between press and release, so the click
// was lost. Buttons are rebuilt only when the set of actions changes.
const rows = new Map();   // name -> { tr, st, acts, key }

function actionsFor(d) {
  const list = [];
  if (monitor) return list;
  if (d.state === 'ringing') list.push(['Answer', answer, '']);
  if (['calling', 'talking'].includes(d.state) && d.pub) list.push(['End', hangUp, 'end']);
  if (['seen', 'online', 'offline', 'busy', 'elsewhere'].includes(d.state)) {
    list.push(['Check', (b) => check(b.name), '']);
    list.push(['Call back', (b) => callBack(b.name), '']);
  }
  list.push(['Settings', openSettings, '']);   // also during a call
  return list;
}

function render() {
  const body = $('bells').tBodies[0];
  for (const [name, row] of rows) {
    if (!bells.has(name)) { row.tr.remove(); rows.delete(name); }
  }
  const sorted = [...bells.values()].sort((a, b) => a.name.localeCompare(b.name));
  sorted.forEach((d, i) => {
    let row = rows.get(d.name);
    if (!row) {
      const tr = document.createElement('tr');
      const name = document.createElement('td');
      name.className = 'name';
      const st = document.createElement('td');
      st.className = 'st';
      const acts = document.createElement('td');
      acts.className = 'acts';
      tr.append(name, st, acts);
      row = { tr, name, st, acts, key: null, alias: null };
      rows.set(d.name, row);
    }
    if (body.children[i] !== row.tr) body.insertBefore(row.tr, body.children[i] || null);
    if (row.tr.className !== d.state) row.tr.className = d.state;
    // The alias set at the doorbell, with its name in small print.
    const alias = (d.settings && d.settings.alias) || '';
    if (row.alias !== alias) {
      row.alias = alias;
      if (alias) {
        const a = document.createElement('span');
        a.className = 'alias';
        a.textContent = alias;
        const n = document.createElement('span');
        n.className = 'serial';
        n.textContent = d.name;
        row.name.replaceChildren(a, n);
      } else {
        row.name.replaceChildren(document.createTextNode(d.name));
      }
    }
    const inCall = ['ringing', 'calling', 'talking'].includes(d.state);
    const channels = channelsText(inCall && d.media ? d.media : d.mediaInfo || statusOf(d).media);
    const text = LABEL[d.state] + (d.call && inCall ? ` (${d.call})` : '') + (channels ? ` [${channels}]` : '') + (d.note ? ` - ${d.note}` : '')
      + (d.buttonFault ? ` - BUTTON FAULT: ${d.buttonFault}` : '')
      + (d.testFault ? ` - TEST FAILED: ${d.testFault}` : '')
      + (d.testMissing ? ` - TEST MISSING since ${clock(d.testMissing)}` : '')
      + (d.bootLoop ? ` - BOOT LOOP since ${clock(d.bootLoop.since)}, ${d.bootLoop.count} starts, last by ${d.bootLoop.reset}` : '');
    if (row.st.textContent !== text) row.st.textContent = text;
    const list = actionsFor(d);
    const key = list.map(([t]) => t).join('|');
    if (key !== row.key) {
      row.key = key;
      row.acts.replaceChildren(...list.map(([t, fn, cls]) => {
        const b = document.createElement('button');
        b.textContent = t;
        if (cls) b.className = cls;
        b.onclick = () => { const cur = bells.get(d.name); if (cur) fn(cur); };   // the current entry, not a stale one
        return b;
      }));
    }
  });
  $('none').classList.toggle('hidden', bells.size > 0);
  const ringing = !monitor && [...bells.values()].some((d) => d.state === 'ringing');
  if (ringing) tone.start(); else tone.stop();
}

// While this desk talks to a doorbell it asks for an attention beep there
// every 14 s; the doorbell mixes it into its speaker.
const ATTENTION_MS = 14000;

// A ringing doorbell repeats its ring every 10 s until a desk answers.
// When the repeats stop, the doorbell has died or lost its
// connection without an `end`: the desk stops ringing. A later repeat
// of the same call rings again.
function ringWatch(d) {
  clearTimeout(d.timer);
  const call = d.call;
  d.timer = setTimeout(() => {
    if (d.state !== 'ringing' || d.call !== call) return;
    log(`${d.name}: no ring repeat for ${RING_SILENT_MS / 1000} s: ring ${call} stopped`, 'err');
    d.call = null;
    setState(d, 'seen', 'ring stopped: doorbell silent');
    release(d);
  }, RING_SILENT_MS);
}

// The doorbell's signals ended (the relay found it gone) during a ring or a
// call: ended here, unless they come back within GONE_WAIT_MS, as on a new
// connection.
function signalsEnded(d) {
  if (!['ringing', 'calling', 'talking'].includes(d.state)) return;
  const gen = d.outGen;
  clearTimeout(d.goneTimer);
  d.goneTimer = setTimeout(() => {
    if (d.outGen !== gen || !session || !['ringing', 'calling', 'talking'].includes(d.state)) return;
    log(`${d.name}: its signals ended: call ${d.call} stopped`, 'err');
    d.call = null;
    setState(d, 'seen', 'doorbell gone');
    release(d);
  }, GONE_WAIT_MS);
}

// No voice from the doorbell for VOICE_SILENT_MS: the call is ended here,
// and `end` is sent in case only its voice is lost.
async function voiceSilent(d) {
  const call = d.call;
  log(`${d.name}: no voice from it for ${VOICE_SILENT_MS / 1000} s: call ${call} ended`, 'err');
  d.call = null;
  setState(d, 'seen', 'doorbell gone: no voice');
  await send(d, 'end', call);
  release(d);
}

function setState(d, st, note = '') {
  d.state = st;
  d.note = note;
  clearTimeout(d.timer);
  d.timer = null;
  if (st === 'ringing') ringWatch(d);
  if (st === 'talking' && !monitor) {
    if (!d.attention) d.attention = setInterval(() => { if (d.pub && d.call) send(d, 'attention', d.call); }, ATTENTION_MS);
  } else if (d.attention) {
    clearInterval(d.attention);
    d.attention = null;
  }
  // Voice runs while the call is green (Stage 7); a monitor only listens.
  if (st === 'talking' && !d.voice && session && !monitor) {
    unlockAudio();
    // The doorbell sends voice without pause (no DTX): when its
    // packets stay away for VOICE_SILENT_MS, as with the media timeout of
    // a session border controller, it is gone and the call ends.
    const heard = { n: 0, at: Date.now() };
    d.voice = new Voice(session, d.name, audioCtx, log, (v) => {
      d.note = `voice: sent ${v.sent}, received ${v.received}, lost ${v.lost}`;
      if (v.received !== heard.n) { heard.n = v.received; heard.at = Date.now(); }
      else if (d.state === 'talking' && Date.now() - heard.at >= VOICE_SILENT_MS) { voiceSilent(d); return; }
      render();
    });
    d.voice.start(nextAlias++);
    // The operator's picture to the doorbell's screen, only if it
    // takes pictures (a display).
    if (takesPictures(d)) {
      d.webcam = new Webcam(session, d.name, log, $('selfView'));
      d.webcam.start(nextAlias++);
      $('selfView').classList.remove('hidden');
    } else {
      log(`${d.name}: no screen there: no pictures sent`);
    }
  } else if (st !== 'talking' && d.voice) {
    d.voice.stop();
    d.voice = null;
  }
  if (st !== 'talking' && d.webcam) {
    d.webcam.stop();
    d.webcam = null;
    $('selfView').classList.add('hidden');
  }
  // Video runs while the call is ours: ringing, calling back or talking (Stage 8).
  if (!['ringing', 'calling', 'talking'].includes(st) && d.video) stopVideo(d);
  render();
}

// Claims a doorbell's incoming track. Resolves true, or false with the
// doorbell's state set to why (offline, or busy at another desk).
// Holds the doorbell's incoming track: only one desk can (the relay allows
// one publisher), which makes the desk that answers first the one that
// gets the call. `quiet`: no state change on failure.
async function claim(d, quiet = false) {
  if (d.pub && d.pub.live) return true;
  try {
    const pub = await session.publish(d.name, 'in', nextAlias++, {
      onEnd: (why) => {
        if (d.pub !== pub) return;
        log(`${d.name}: our track to it ended (${why})`);
        d.pub = null;
        if (['calling', 'talking', 'ringing'].includes(d.state)) setState(d, 'online', 'connection to it lost');
        else render();
      },
    });
    d.pub = pub;
    return true;
  } catch (e) {
    d.pub = null;
    d.claimError = e;
    if (quiet) return false;
    if (e.code === ERR.UNINTERESTED) setState(d, 'offline');
    else if (e.code === ERR.NOT_SUPPORTED) setState(d, 'busy');
    else { log(`${d.name}: cannot reach it: ${e.message}`, 'err'); setState(d, 'seen', 'unreachable'); }
    return false;
  }
}

// Gives the doorbell's incoming track back, after a moment for the last
// signal to arrive; the doorbell then waits for the next desk.
async function release(d) {
  const pub = d.pub;
  d.pub = null;
  if (!pub) return;
  await sleep(300);
  await pub.done();
}

async function send(d, word, id, media) {
  const text = media ? `${word} ${id} ${JSON.stringify(media)}` : `${word} ${id}`;
  if (!d.pub || !d.pub.live) {
    log(`${d.name}: cannot send "${text}": not holding its track`, 'err');
    return false;
  }
  try {
    await d.pub.send(enc.encode(text));
    log(`to ${d.name}: ${text}`, 'out');
    return true;
  } catch (e) {
    log(`${d.name}: sending "${text}" failed: ${e}`, 'err');
    return false;
  }
}

// What the doorbell reports: its `status`, or for older firmware
// the read-only fields of its settings.
function statusOf(d) {
  return d.status || d.statusOld || {};
}

function statusChanged(d, name) {
  const st = statusOf(d);
  const bs = typeof st.button_state === 'string' ? st.button_state : '';
  d.buttonFault = bs.startsWith('fault') ? bs.slice(7) : null;
  if (st.test_failing !== undefined) {
    d.testFault = st.test_failing ? ((st.test_last && st.test_last.why) || 'yes') : null;
  }
  render();
  if (panelFor === name) fillPanel();
}

async function onSignal(name, text) {
  const d = bell(name);
  if (text.startsWith('settings ')) {          // all its settings, as they are
    const settings = jsonObject(text.slice(9));
    if (!settings) {
      log(`${name}: settings not readable: ${text}`, 'err');
      return;
    }
    d.settings = settings;
    log(`from ${name}: ${text}`, 'in');
    // With firmware 2.3.x and older the read-only fields came here.
    if (d.settings.firmware && !d.status) d.statusOld = { ...d.settings, media: cleanMedia(d.settings.media) };
    statusChanged(d, name);
    return;
  }
  if (text.startsWith('media ')) {             // reply to `get media`: for display only
    d.mediaInfo = mediaOf(text);
    log(`from ${name}: ${text}`, 'in');
    render();
    if (panelFor === name) fillPanel();
    return;
  }
  if (text.startsWith('status ')) {            // what the doorbell reports
    const status = jsonObject(text.slice(7));
    if (!status) {
      log(`${name}: status not readable: ${text}`, 'err');
      return;
    }
    if ('media' in status) status.media = cleanMedia(status.media);
    d.status = status;
    d.statusAt = Date.now();
    d.statusOld = null;
    log(`from ${name}: ${text}`, 'in');
    statusChanged(d, name);
    return;
  }
  // The ring button: faults, recovery, notes.
  if (text.startsWith('fault button ')) {
    d.buttonFault = text.slice(13);
    log(`${name}: ring button fault: ${d.buttonFault}`, 'err');
    render();
    return;
  }
  // The periodic test call: the doorbell's own words to the test
  // service are not for desks; `test failed <why>` and `test ok` are.
  if (text.startsWith('test ')) {
    if (text.startsWith('test failed ')) {
      d.testFault = text.slice(12);
      log(`${name}: test calls fail: ${d.testFault}`, 'err');
    } else if (text === 'test ok') {
      d.testFault = null;
      log(`${name}: test call passed again`, 'in');
    }
    render();
    return;
  }
  if (text.startsWith('button ')) {
    if (text.startsWith('button ok') || text.startsWith('button learned')) d.buttonFault = null;
    log(`from ${name}: ${text}`, 'in');
    render();
    return;
  }
  const [word, arg] = text.split(' ');
  if (word === 'alive') {
    if (['seen', 'offline', 'busy', 'elsewhere'].includes(d.state)) setState(d, 'online');
    return;
  }
  log(`from ${name}: ${text}`, 'in');
  if (!/^[0-9a-f]{8}$/.test(arg || '')) return;

  if (monitor) {                           // follow the call, take no part
    if (word === 'ring' && d.state !== 'talking') { d.call = arg; setState(d, 'ringing'); }
    else if (word === 'answer') { d.call = arg; setState(d, 'talking', 'watching'); }
    else if (word === 'end' && d.call === arg) { d.call = null; setState(d, 'online'); }
    return;
  }

  if (word === 'ring') {
    // Every desk rings; the doorbell repeats the ring every 10 s until one
    // answers. Each ring carries what the doorbell sends and takes,
    // so a desk that just started has it too.
    d.media = mediaOf(text);
    if (d.call === arg && ['ringing', 'talking', 'elsewhere'].includes(d.state)) {
      if (d.state === 'ringing') ringWatch(d);                     // it is still there
      if (d.state === 'talking' && d.pub) send(d, 'answer', arg, d.media ? DESK_MEDIA : null);   // our answer may have been lost
      if (d.state === 'ringing') confirmRing(d, arg);                // not confirmed yet: try again
      return;
    }
    d.call = arg;
    setState(d, 'ringing');
    confirmRing(d, arg);
  } else if (word === 'answer' && d.state === 'calling' && d.call === arg) {
    d.media = mediaOf(text);                   // its description, in its answer
    setState(d, 'talking', 'answered by the doorbell');
  } else if (word === 'answer' && d.state === 'ringing' && d.call === arg) {
    taken(d);                              // another desk answered
  } else if (word === 'answer' && d.state === 'talking' && d.call === arg) {
    d.answerSeen = arg;                    // the doorbell confirms our answer
  } else if (word === 'end' && d.call === arg) {
    log(`${name}: the doorbell ended call ${arg}`);
    d.call = null;
    setState(d, 'online');
    release(d);
  }
}

function stopVideo(d) {
  d.video.stop();
  d.video = null;
  $('videoBox').classList.add('hidden');
}

// The first desk to answer gets the call. Another desk may hold the track
// for a moment to confirm the ring, so a refused claim is tried again for
// 2 s, unless the doorbell says meanwhile that someone else answered.
// A doorbell that does not listen any more (3 refusals in a row saying so)
// is gone: the ring stops at once.
async function answer(d) {
  const call = d.call;
  let deaf = 0;
  for (let i = 0; i < 7 && !(await claim(d, true)); i++) {
    if (d.state !== 'ringing' || d.call !== call) return;
    deaf = d.claimError && d.claimError.code === ERR.UNINTERESTED ? deaf + 1 : 0;
    if (deaf >= 3) {
      log(`${d.name}: it does not listen: ring ${call} stopped`, 'err');
      d.call = null;
      setState(d, 'seen', 'doorbell gone');
      return;
    }
    await sleep(300);
  }
  if (d.state !== 'ringing' || d.call !== call) { release(d); return; }
  if (!d.pub) { taken(d); return; }
  setState(d, 'talking');                  // voice ready before the doorbell's arrives
  d.answerSeen = null;
  // Our description only to a doorbell that sent its own: older
  // firmware takes only `answer <call>`.
  if (!(await send(d, 'answer', call, d.media ? DESK_MEDIA : null))) { setState(d, 'ringing'); release(d); return; }
  // The doorbell confirms with its own `answer <call>`; without it our
  // answer goes out once more after ANSWER_AGAIN_MS (it may have been
  // lost), and after ANSWER_WAIT_MS the doorbell is not there. No
  // `end` then: a doorbell that never got the answer still rings, and the
  // `end` would stop the visitor's ring; one that did answer rings again
  // by itself when our attention signals stay away.
  const waiting = () => d.state === 'talking' && d.call === call && d.answerSeen !== call;
  d.timer = setTimeout(() => {
    if (!waiting()) return;
    send(d, 'answer', call, d.media ? DESK_MEDIA : null);
    d.timer = setTimeout(() => {
      if (!waiting()) return;
      log(`${d.name}: no answer back within ${ANSWER_WAIT_MS / 1000} s: call ${call} given up`, 'err');
      d.call = null;
      setState(d, 'seen', 'no response from the doorbell');
      release(d);
    }, ANSWER_WAIT_MS - ANSWER_AGAIN_MS);
  }, ANSWER_AGAIN_MS);
}

function taken(d) {
  setState(d, 'elsewhere');
  d.timer = setTimeout(() => setState(d, 'online'), ELSEWHERE_MS);
}

// Tells the doorbell a desk rings (its screen turns yellow): holds the
// track just long enough to send `ringing`; if another desk holds it, that
// desk does it.
// A confirmation that fails (the track is held for a moment by another
// desk, or the doorbell is just subscribing again) is tried again with the
// doorbell's next ring repeat, 10 s later.
async function confirmRing(d, call) {
  if (d.pub || d.confirmed === call) return;
  if (!(await claim(d, true))) {
    const e = d.claimError || {};
    const why = `${e.code !== undefined ? `code ${e.code}: ` : ''}${e.message || e}`;
    log(`${d.name}: ring ${call} not confirmed (${why}); again at its next repeat`, 'err');
    report(`ring: ${d.name} ${call} not confirmed: ${why}`);
    return;
  }
  if (d.state === 'ringing' && d.call === call) {
    if (await send(d, 'ringing', call)) d.confirmed = call;
  }
  if (d.state !== 'talking') release(d);
}

async function hangUp(d) {
  const id = d.call;
  d.call = null;
  setState(d, 'online');
  await send(d, 'end', id);
  release(d);
}

async function callBack(name) {
  if (!session) return;
  const d = bell(name);
  if (!(await claim(d))) return;
  d.call = newCallId();
  d.media = null;                          // the doorbell's comes with its answer
  setState(d, 'calling');
  // Our description only if its status shows it reads one (newer firmware);
  // older firmware takes only `call <call>`.
  await send(d, 'call', d.call, statusOf(d).media ? DESK_MEDIA : null);
  const id = d.call;
  d.timer = setTimeout(async () => {
    if (d.state !== 'calling' || d.call !== id) return;
    log(`${name}: no answer to callback ${id}`, 'err');
    d.call = null;
    setState(d, 'online', 'callback not answered');
    await send(d, 'end', id);
    release(d);
  }, CALLBACK_WAIT_MS);
}

// Is the doorbell there? Claim its track for a moment: the relay refuses
// at once if it is offline; if it is there, it answers `alive`.
async function check(name) {
  if (!session) return;
  const d = bell(name);
  if (['ringing', 'calling', 'talking'].includes(d.state)) return;
  if (await claim(d)) {
    setState(d, 'online');
    await sleep(1500);
    if (!['ringing', 'calling', 'talking'].includes(d.state)) release(d);
  }
}

// --- page ---------------------------------------------------------------------

$('loginForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  unlockAudio();
  $('loginError').textContent = '';
  const body = new URLSearchParams({ user: $('user').value.trim(), password: $('password').value });
  const res = await fetch('/login', { method: 'POST', body });
  const answerBody = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok) {
    $('loginError').textContent = answerBody.error || `HTTP ${res.status}`;
    return;
  }
  login = answerBody;
  monitor = $('monitorMode').checked;
  report(`voice: desk page 2026-12-06 logged in as ${login.name}`);
  $('login').classList.add('hidden');
  $('desk').classList.remove('hidden');
  $('doorbell').value = login.doorbell;
  $('who').textContent = `At the daphnis relay this desk is ${login.name}. It hears every doorbell under ${PREFIX}.`
    + (monitor ? ' MONITOR: it watches and listens to calls and takes no part.' : '');
  render();
  if (!('WebTransport' in window)) {
    log('This browser has no WebTransport.', 'err');
    return;
  }
  connectLoop();
});

$('reachForm').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const name = $('doorbell').value.trim();
  if (name) callBack(name);
});
$('check').addEventListener('click', () => {
  const name = $('doorbell').value.trim();
  if (name) check(name);
});

// Close the session when the page goes, so the daphnis relay ends the desk's
// requests at once instead of after the idle timeout.
addEventListener('pagehide', () => { if (transport) transport.close({ closeCode: 0, reason: 'page closed' }); });

// After a restart of the web relay (Docker restarts its containers when the
// computer wakes up) the certificate hash may have changed: take the current
// one from /info, which also says whether our login still holds.
// Returns true or false for the login, or null when the web relay does not
// answer (not there yet: try again).
async function refreshInfo() {
  try {
    const res = await fetch(`/info?token=${encodeURIComponent(login.token)}`, { cache: 'no-store' });
    if (!res.ok) return null;
    const info = await res.json();
    if (info.port) login.port = info.port;
    if (info.certHash) login.certHash = info.certHash;
    return typeof info.login === 'boolean' ? info.login : null;
  } catch { return null; }                       // the web relay is not there yet
}

// --- monitor desk: one more subscriber; the doorbell does not know -

// Every media track of a call: the doorbell's video and voice, the desk's
// voice and pictures.
function monitorTrack(namespace, base) {
  const d = bells.get(namespace);
  if (base === 'video' && d) {
    if (d.video) stopVideo(d);
    d.video = new VideoView($('video'), log, (v) => {
      $('videoStats').textContent = `${v.frames} frames (${v.keys} key), ${v.decoded} shown, ${Math.round(v.bytes / 1024)} KB`;
    });
    $('videoLabel').textContent = `${namespace} (monitor)`;
    $('videoBox').classList.remove('hidden');
    return { onObject: (g, o, p, ts) => { if (d.video) d.video.receive(g, o, p, ts); }, onEnd: () => { if (d.video) stopVideo(d); } };
  }
  if (base === 'audio-out' || base === 'audio-in') {
    unlockAudio();
    const who = base === 'audio-out' ? 'doorbell' : 'operator';
    const v = new Voice(session, namespace, audioCtx, (t, k) => log(t.replace('voice:', `voice (${who}):`), k), () => {});
    v.start(0, false);
    log(`monitor: hearing the ${who} on ${namespace}/${base}`);
    return { onDatagram: (g, ts, p) => v.receive(g, ts, p), onEnd: () => v.stop() };
  }
  if (base === 'in' && d) {
    // The answering desk's signals to the doorbell: its `end` ends the call
    // here too (the doorbell does not announce it).
    return {
      onObject: (g, o, p) => {
        const [word, arg] = dec.decode(p).split(' ');
        if (word === 'end' && d.call === arg) { d.call = null; setState(d, 'online'); }
      },
      onEnd: () => {},
    };
  }
  if (base === 'video-in') {
    log(`monitor: seeing the operator's pictures on ${namespace}/video-in`);
    return { onObject: (g, o, p) => showDeskPicture(p), onEnd: () => $('deskViewBox').classList.add('hidden') };
  }
  return null;
}

let deskPictureBusy = false;
function showDeskPicture(payload) {
  if (deskPictureBusy) return;               // the next one comes in 250 ms
  deskPictureBusy = true;
  createImageBitmap(new Blob([payload], { type: 'image/jpeg' })).then((b) => {
    const c = $('deskView');
    c.getContext('2d').drawImage(b, 0, 0, c.width, c.height);
    b.close();
    $('deskViewBox').classList.remove('hidden');
    $('videoBox').classList.remove('hidden');
  }).catch(() => {}).finally(() => { deskPictureBusy = false; });
}

async function connectLoop() {
  let failures = 0;
  for (;;) {
    const url = `https://${location.hostname}:${login.port}/moqt?token=${login.token}`;
    state('stRelay', 'wait', 'relay: connecting');
    try {
      transport = new WebTransport(url, {
        serverCertificateHashes: [{ algorithm: 'sha-256', value: new Uint8Array(login.certHash) }],
      });
      await transport.ready;
      failures = 0;
      session = new MoqSession(transport, (t) => log(t));
      session.onTrack = ({ namespace, name }) => {
        // Doorbell tracks carry a per-session suffix (`out.<n>`).
        const base = name.split('.')[0];
        if (monitor && base !== 'out') return monitorTrack(namespace, base);
        if (base === 'video') {
          const d = bells.get(namespace);
          if (!d || !d.pub || !['ringing', 'calling', 'talking'].includes(d.state)) return null;
          if (d.video) stopVideo(d);
          d.video = new VideoView($('video'), log, (v) => {
            $('videoStats').textContent = `${v.frames} frames (${v.keys} key), ${v.decoded} shown, ${Math.round(v.bytes / 1024)} KB`;
          });
          $('videoLabel').textContent = namespace;
          $('videoBox').classList.remove('hidden');
          return { onObject: (g, o, p, ts) => { if (d.video) d.video.receive(g, o, p, ts); }, onEnd: () => {} };
        }
        if (base === 'audio-out') {
          // Only the desk in the call takes a doorbell's voice.
          const d = bells.get(namespace);
          if (!d || !d.pub || !['calling', 'talking'].includes(d.state)) return null;
          return { onDatagram: (g, ts, p) => { if (d.voice) d.voice.receive(g, ts, p); }, onEnd: () => {} };
        }
        if (base === 'testcall') {
          // The test service: `test missing <since> <interval_h>`, `test ok`;
          // `test bootloop <count> <since> <reset>`, `test bootloop over`.
          const d = bell(namespace);
          return {
            onObject: (group, object, payload) => {
              const t = dec.decode(payload);
              const bad = t.startsWith('test missing') || (t.startsWith('test bootloop ') && t !== 'test bootloop over');
              log(`test service about ${namespace}: ${t}`, bad ? 'err' : 'in');
              if (t.startsWith('test missing ')) d.testMissing = t.split(' ')[2];
              else if (t === 'test ok') d.testMissing = null;
              else if (t === 'test bootloop over') d.bootLoop = null;
              else if (t.startsWith('test bootloop ')) {
                const [, , count, since, ...reset] = t.split(' ');
                d.bootLoop = { count, since, reset: reset.join(' ') };
              }
              render();
            },
            onEnd: () => {},
          };
        }
        if (base !== 'out') return null;
        const d = bell(namespace);
        d.outGen = (d.outGen || 0) + 1;             // its signals (again): not gone
        const gen = d.outGen;
        if (d.state === 'offline') setState(d, 'seen');
        else render();
        return {
          onObject: (group, object, payload) => onSignal(namespace, dec.decode(payload)),
          onEnd: () => { if (d.outGen === gen) signalsEnded(d); },
        };
      };
      const started = performance.now();
      await session.setup(Date.now());
      state('stRelay', 'ok', 'relay: connected');
      log(`connected to the daphnis relay through the web relay, SETUP done in ${Math.round(performance.now() - started)} ms`);
      await session.subscribeTracks(PREFIX);
      state('stHear', 'ok', `hearing every doorbell under ${PREFIX}`);
      log(`SUBSCRIBE_TRACKS ${PREFIX} accepted`);
      const info = await transport.closed;
      log(`session ended: ${info.closeCode ?? ''} ${info.reason ?? ''}`, 'err');
    } catch (e) {
      log(`connection: ${e.message || e}`, 'err');
      failures++;
    }
    session = null;
    // Only a web relay that says so ends the login; one that is slow or away
    // (a restart, a deploy, the network) is tried again and again (before,
    // after 3 failures, about 9 s, the desk logged out and took no rings).
    // The certificate's hash is read again before every new try: the web
    // relay renews its certificate while running.
    const held = await refreshInfo();
    if (failures && held === false) {
      log('the web relay does not take this login any more: log in again', 'err');
      $('desk').classList.add('hidden');
      $('login').classList.remove('hidden');
      $('loginError').textContent = 'The login has ended (expired, or made before a reset of the web relay). Please log in again.';
      return;
    }
    for (const d of bells.values()) {
      d.pub = null;
      if (d.voice) { d.voice.stop(); d.voice = null; }
      if (d.webcam) { d.webcam.stop(); d.webcam = null; }
      if (d.video) stopVideo(d);
      if (['ringing', 'calling', 'talking'].includes(d.state)) { d.call = null; d.state = 'seen'; d.note = 'desk reconnected'; }
    }
    render();
    const wait = RECONNECT_MS[Math.min(failures, RECONNECT_MS.length - 1)];
    state('stRelay', 'bad', failures ? `relay: disconnected, trying again in ${wait / 1000} s (${failures} failed)` : 'relay: disconnected');
    state('stHear', '', 'hearing the doorbells');
    await sleep(wait);
  }
}

// A ring tone while a doorbell rings at this desk (the login click allows
// the audio).
const tone = {
  ctx: null, timer: null,
  start() {
    if (this.timer || !audioCtx) return;
    this.ctx = audioCtx;
    const beep = () => {
      for (const [at, f] of [[0, 880], [0.25, 660]]) {
        const o = this.ctx.createOscillator();
        const g = this.ctx.createGain();
        o.frequency.value = f;
        g.gain.setValueAtTime(0.15, this.ctx.currentTime + at);
        g.gain.exponentialRampToValueAtTime(0.001, this.ctx.currentTime + at + 0.22);
        o.connect(g).connect(this.ctx.destination);
        o.start(this.ctx.currentTime + at);
        o.stop(this.ctx.currentTime + at + 0.23);
      }
    };
    beep();
    this.timer = setInterval(beep, 1500);
  },
  stop() {
    clearInterval(this.timer);
    this.timer = null;
  },
};

// --- settings of a doorbell -------------------------------------------

let panelFor = null;        // the doorbell whose settings are open

// Sends one settings signal. During a call this desk holds the doorbell's
// incoming track already; else it takes it for a moment and gives it back
// 2 s after the last change, so the doorbell stays free for the desk that
// answers a ring.
async function sendSetting(d, text) {
  const held = d.pub && d.pub.live;
  if (!held && !(await claim(d, true))) {
    $('setNote').textContent = d.claimError && d.claimError.code === ERR.UNINTERESTED
      ? 'The doorbell is not connected.' : 'Another desk holds the doorbell just now; try again in a moment.';
    return false;
  }
  try {
    await d.pub.send(enc.encode(text));
    // never show a password in the log
    log(`to ${d.name}: ${text.includes('"console_password"') ? 'set {"console_password": (not shown)}' : text}`, 'out');
    $('setNote').textContent = '';
  } catch (e) {
    log(`${d.name}: sending "${text}" failed: ${e}`, 'err');
    return false;
  }
  if (!held || d.settingsHold) {
    d.settingsHold = true;
    clearTimeout(d.settingsTimer);
    d.settingsTimer = setTimeout(() => {
      d.settingsHold = false;
      if (!['ringing', 'calling', 'talking'].includes(d.state)) release(d);
    }, 2000);
  }
  return true;
}

async function openSettings(d) {
  panelFor = d.name;
  $('settings').classList.remove('hidden');
  $('setNote').textContent = d.settings ? '' : 'Asking the doorbell...';
  fillPanel();
  // One after the other: both would claim the doorbell at once otherwise.
  if (await sendSetting(d, 'get settings') && await sendSetting(d, 'get status')) sendSetting(d, 'get media');
}

const SLIDERS = [
  ['setSpeaker', 'outSpeaker', 'speaker', (v) => `${v}%`],
  ['setMic', 'outMic', 'mic', (v) => `${v} dB`],
  ['setAgc', 'outAgc', 'agc_gain_db', (v) => `${v} dB`],
  ['setBrightness', 'outBrightness', 'brightness', (v) => `${v}%`],
  ['setHold', 'outHold', 'ring_hold_ms', (v) => `${(v / 1000).toFixed(1)} s`],
  ['setTest', 'outTest', 'test_interval_h', (v) => `${v} h`],
];

// The doorbell's connection record: kept in its RAM since its start.
function span(s) {
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.floor(s % 3600 / 60)} min`;
  return `${Math.floor(s / 86400)} d ${Math.floor(s % 86400 / 3600)} h`;
}
function clock(iso) {
  if (!iso) return '?';
  const t = new Date(iso);
  const sameDay = t.toDateString() === new Date().toDateString();
  return sameDay ? t.toLocaleTimeString() : t.toLocaleString();
}
function recordText(set, at) {
  if (set.up_s === undefined) return '';
  const up = set.up_s + Math.floor((Date.now() - (at || Date.now())) / 1000);
  const parts = [`up ${span(up)} (${set.reset || '?'})`];
  if (set.online_since) parts.push(`online since ${clock(set.online_since)}`);
  if (set.off_s !== undefined) parts.push(`${span(set.off_s)} offline in all`);
  if (!set.drops) parts.push('no drops');
  else {
    const l = set.last_drop || {};
    parts.push(`${set.drops} drop${set.drops > 1 ? 's' : ''}, last ${clock(l.at)}, ${span(l.off_s || 0)} offline: ${l.why || '?'}`);
  }
  return parts.join(' · ');
}

// The periodic test call, from the status.
function testText(st, at) {
  if (st.test === 'running') return 'test call running';
  if (st.test_next_s === undefined) return '';
  const left = Math.max(0, st.test_next_s - Math.floor((Date.now() - (at || Date.now())) / 1000));
  const parts = [left ? `next test call in ${span(left)}` : 'test call due'];
  const l = st.test_last;
  if (l) {
    parts.push(`last ${clock(l.at)}: ${l.ok ? 'ok' : 'FAILED'}${l.quality ? `, quality ${l.quality.toFixed(2)}` : ''}${l.ok ? '' : ` (${l.why})`}`);
  } else {
    parts.push('none since the start');
  }
  if (st.test_failing) parts.push('FAILING');
  return parts.join(' · ');
}

// Shows what the doorbell holds; a field being edited is left alone.
function fillPanel() {
  const d = bells.get(panelFor);
  if (!d) return;
  const set = d.settings || {};
  const st = statusOf(d);
  $('setTitle').textContent = set.alias || d.name;
  const found = st.display === undefined ? '' : `display ${st.display ? 'yes' : 'no'}, camera ${st.camera ? 'yes' : st.camera === false ? 'no' : '?'}`;
  $('setInfo').textContent = [d.name, st.setup, st.firmware && `firmware ${st.firmware}`,
    st.relay && `relay: ${st.relay}`, found, channelsText(d.mediaInfo || st.media)].filter(Boolean).join(' · ');
  $('setRecord').textContent = recordText(st, d.statusAt);
  $('setTestInfo').textContent = testText(st, d.statusAt);
  $('statusJson').textContent = d.status ? JSON.stringify(d.status, null, 1) : '';
  if (document.activeElement !== $('setAlias')) $('setAlias').value = set.alias || '';
  for (const [input, out, key, fmt] of SLIDERS) {
    if (set[key] === undefined) continue;
    if (document.activeElement !== $(input)) $(input).value = set[key];
    $(out).textContent = fmt($(input).value);
  }
  $('setJson').textContent = d.settings ? JSON.stringify(d.settings, null, 1) : '';
  if (set.button_mode) $('setButton').value = set.button_mode;
  $('outButton').textContent = st.button_state || '';
  const screen = st.display !== false;
  $('setBrightness').disabled = !screen;
  $('lblBrightness').classList.toggle('off', !screen);
  $('setBrightness').classList.toggle('off', !screen);
}

for (const [input, out, key, fmt] of SLIDERS) {
  let timer = null;
  $(input).addEventListener('input', () => {
    $(out).textContent = fmt($(input).value);
    clearTimeout(timer);                       // while dragging: at most every 150 ms
    timer = setTimeout(() => {
      const d = bells.get(panelFor);
      if (d) sendSetting(d, `set ${JSON.stringify({ [key]: Number($(input).value) })}`);
    }, 150);
  });
}
$('setButton').addEventListener('change', () => {
  const d = bells.get(panelFor);
  if (d) sendSetting(d, `set ${JSON.stringify({ button_mode: $('setButton').value })}`);
});
$('setAlias').addEventListener('change', () => {
  const d = bells.get(panelFor);
  if (d) sendSetting(d, `set ${JSON.stringify({ alias: $('setAlias').value.trim() })}`);
});
// The serial console's password for `settings set`, write only:
// the doorbell keeps a salted hash, never sends it back. 2.6.0 and later.
$('setPwForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const d = bells.get(panelFor);
  const pw = $('setPw').value;
  if (!d) return;
  if (!/^[\x21-\x7e]{4,32}$/.test(pw)) {
    $('setNote').textContent = 'Console password: 4 to 32 characters, no spaces.';
    return;
  }
  if (await sendSetting(d, `set ${JSON.stringify({ console_password: pw })}`)) {
    $('setPw').value = '';
    $('setNote').textContent = 'Console password set (firmware 2.6.0 or later).';
  }
});
// Any settings as JSON, as on the serial console: `set <json>`.
$('setJsonForm').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const d = bells.get(panelFor);
  const text = $('setJsonIn').value.trim();
  if (!d || !text) return;
  try {
    const obj = JSON.parse(text);
    if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) throw new Error('not an object');
    sendSetting(d, `set ${JSON.stringify(obj)}`);
    $('setJsonIn').value = '';
  } catch (e) {
    $('setNote').textContent = `Not a JSON object: ${e.message}`;
  }
});
// A test call now: the desk lets go of the doorbell at once, as the
// test service must take its line; the status is asked again afterwards.
$('setTestNow').addEventListener('click', async () => {
  const d = bells.get(panelFor);
  if (!d) return;
  if (['ringing', 'calling', 'talking'].includes(d.state)) {
    $('setNote').textContent = 'Not during a call.';
    return;
  }
  if (!(await sendSetting(d, 'test'))) return;
  clearTimeout(d.settingsTimer);
  d.settingsHold = false;
  release(d);
  $('setNote').textContent = 'Test call asked; the result shows here in about 20 s.';
  setTimeout(async () => {
    if (panelFor === d.name && await sendSetting(d, 'get status')) $('setNote').textContent = '';
  }, 20000);
});

$('setRestart').addEventListener('click', () => {
  const d = bells.get(panelFor);
  if (!d) return;
  if (['ringing', 'calling', 'talking'].includes(d.state)) {
    $('setNote').textContent = 'Not during a call.';
    return;
  }
  if (confirm(`Restart ${(d.settings && d.settings.alias) || d.name}? It is away for about 10 s.`)) sendSetting(d, 'restart');
});
$('setClose').addEventListener('click', () => {
  panelFor = null;
  $('settings').classList.add('hidden');
});
