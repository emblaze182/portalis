// Shared by the headless desk tests: a logged-in desk page and helpers.
//   BELL     part of the doorbell's device name to watch (its serial)
//   DESK_PW  the desk password of the local stack (default: doorbell)
import { chromium } from 'playwright';

export const BELL = process.env.BELL || '';
const t0 = Date.now();
let last = '';

export async function desk({ media = false } = {}) {
  const args = ['--autoplay-policy=no-user-gesture-required'];
  if (media) args.push('--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream');
  const browser = await chromium.launch({ args });
  // DESK_URL: the page elsewhere than in the web relay's own network (the
  // chaos tests, which restart the web relay), e.g. https://webrelay:8443.
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, ...(media ? { permissions: ['microphone', 'camera'] } : {}) });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => console.log(`[page error] ${e}`));
  await page.goto(process.env.DESK_URL || 'http://localhost:8080');
  await page.fill('#password', process.env.DESK_PW || 'doorbell');
  await page.click('#loginForm button[type=submit]');
  return { browser, page };
}

// The doorbell's row in the list, as one line of text.
export async function row(page) {
  const rows = await page.$$eval('#bells tbody tr', (t) => t.map((x) => x.innerText.replace(/\s+/g, ' ')));
  return rows.filter((r) => r.includes(BELL)).join(' | ').slice(0, 160);
}

async function show(page) {
  const r = await row(page);
  if (r !== last) { console.log(`${((Date.now() - t0) / 1000).toFixed(1)}s ${r}`); last = r; }
  return r;
}

// Prints the row whenever it changes, for `ms`.
export async function watch(page, ms) {
  for (const end = Date.now() + ms; Date.now() < end;) { await show(page); await page.waitForTimeout(250); }
}

// Prints row changes until the row matches `re`; gives up after `ms`.
export async function until(page, re, ms = 90000) {
  for (const end = Date.now() + ms; !re.test(await show(page));) {
    if (Date.now() > end) { console.log(`gave up waiting for ${re}`); process.exit(1); }
    await page.waitForTimeout(250);
  }
}

// Presses a button in the doorbell's row: the row containing BELL, so
// another doorbell listed first is never pressed.
export const click = (page, label) =>
  page.click(`#bells tbody tr:has-text("${BELL}") button:has-text("${label}")`)
    .catch(() => console.log(`no ${label} button`));

// The desk's log lines about the doorbell that match `re`.
export async function logLines(page, re) {
  const log = await page.$$eval('#log div', (ds) => ds.map((d) => d.textContent));
  for (const l of log) if (l.includes(BELL) && re.test(l)) console.log('log: ' + l.slice(0, 200));
}
