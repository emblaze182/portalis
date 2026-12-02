// The desk of the chaos tests (tools/test/chaos/run.py): answers every ring
// of BELL after ANSWER_S (default 2), holds the call HOLD_S (default 20),
// then ends it, for as long as it runs. Prints one line per event, read by
// run.py: `EVENT <seconds> <what> | <row>`.
import { desk, row, click } from './common.mjs';

const ANSWER_S = Number(process.env.ANSWER_S || 2);
const HOLD_S = Number(process.env.HOLD_S || 20);
const t0 = Date.now();
const say = (what, r) => console.log(`EVENT ${((Date.now() - t0) / 1000).toFixed(1)} ${what} | ${r}`);

const { page } = await desk({ media: true });
let last = '';
let since = Date.now();
let logSeen = 0;
for (;;) {
  if (process.env.DESKLOG) {                        // the page's own log, new lines only
    const lines = await page.$$eval('#log div', (ds) => ds.map((d) => d.textContent));
    if (lines.length < logSeen) logSeen = 0;
    for (const l of lines.slice(logSeen)) console.log(`LOG ${((Date.now() - t0) / 1000).toFixed(1)} ${l.slice(0, 220)}`);
    logSeen = lines.length;
  }
  const r = await row(page);
  const st = /IN CALL/.test(r) ? 'talking' : /RINGING/.test(r) ? 'ringing' : /calling back/.test(r) ? 'calling'
    : /offline/.test(r) ? 'offline' : r ? 'idle' : 'none';
  if (st !== last) { say(st, r); last = st; since = Date.now(); }
  if (st === 'ringing' && Date.now() - since > ANSWER_S * 1000) { say('answer', r); await click(page, 'Answer'); since = Date.now(); }
  if (st === 'talking' && Date.now() - since > HOLD_S * 1000) { say('end', r); await click(page, 'End'); since = Date.now(); }
  await page.waitForTimeout(250);
}
