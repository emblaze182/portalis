// Drives the test desk page in headless Chromium, from inside the web
// relay's network namespace, so the page is at localhost (a secure context):
//   docker run --rm --network container:portalis-webrelay-1 \
//     -v "$PWD/tools/webrelay/test:/t:ro" mcr.microsoft.com/playwright:v1.49.0-jammy \
//     sh -c 'mkdir /w && cd /w && npm i --silent playwright@1.49.0 && cp /t/desk_check.mjs . && node desk_check.mjs'
// Logs in, checks the doorbell, calls it back (the doorbell answers by
// itself), ends after TALK seconds, then watches for SECONDS in all and
// answers any ring after ANSWER_AFTER seconds. Prints the page's log.
// WATCH=1 skips the check and the call-back: run several to test who of
// several desks gets a ring (the first to answer).
import { chromium } from 'playwright';

const base = process.env.DESK || 'http://localhost:8080';
const seconds = Number(process.env.SECONDS || 40);
const answerAfter = Number(process.env.ANSWER_AFTER || 3) * 1000;
const talk = Number(process.env.TALK || 5) * 1000;
// A fake microphone (a beep tone) and no permission prompt, for voice.
// MIC=0: no microphone at all, so the desk sends no voice.
const browser = await chromium.launch({
  args: process.env.MIC === '0' ? ['--autoplay-policy=no-user-gesture-required']
    : ['--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream',
       '--autoplay-policy=no-user-gesture-required'],
});
// INSECURE=1: accept the web relay's self-signed HTTPS certificate, as a
// person on the LAN does once.
const page = await (await browser.newContext({ ignoreHTTPSErrors: process.env.INSECURE === '1' })).newPage();
// NO_MSTP=1: hide MediaStreamTrackProcessor, as Safari has none, to test
// the AudioWorklet path.
if (process.env.NO_MSTP === '1') await page.addInitScript(() => { delete window.MediaStreamTrackProcessor; });
// NO_ATTENTION=1: the page sends no attention signals while talking, as a
// dead page would; the doorbell ends the call after two missing.
if (process.env.NO_ATTENTION === '1') {
  await page.route('**/app.js', async (route) => {
    const res = await route.fetch();
    const js = (await res.text()).replace('const ATTENTION_MS = 14000', 'const ATTENTION_MS = 3600000');
    await route.fulfill({ response: res, body: js });
  });
}
page.on('pageerror', (e) => console.log(`[page error] ${e}`));
await page.goto(base);
console.log(`--- secure context: ${await page.evaluate(() => isSecureContext)}, WebTransport: ${await page.evaluate(() => 'WebTransport' in window)}`);
await page.fill('#password', process.env.PASSWORD || 'doorbell');
// MONITOR=1: log in as a monitor desk; use with WATCH=1.
if (process.env.MONITOR === '1') await page.check('#monitorMode');
await page.click('#loginForm button[type=submit]');
let printed = 0;
const flush = async () => {
  const lines = await page.$$eval('#log div', (ds) => ds.map((d) => d.textContent));
  for (; printed < lines.length; printed++) console.log(lines[printed]);
};
const rows = async () => (await page.$$eval('#bells tbody tr', (trs) => trs.map((t) => t.innerText.replace(/\s+/g, ' ')))).join(' | ');
await page.waitForTimeout(2000);
await flush();
// WATCH=1: no check and no call-back; only wait for rings (several desks).
if (process.env.WATCH !== '1') {
  console.log('--- check');
  const t0 = Date.now();
  await page.click('#check');
  await page.waitForTimeout(1000);
  console.log(`--- after check (${Date.now() - t0} ms): ${await rows()}`);
  await page.waitForTimeout(2000);
  if (process.env.RECORD) await page.evaluate(() => { globalThis.voiceRecord = []; });
  if (process.env.VIDEO_OUT) await page.evaluate(() => { globalThis.videoRecord = []; });
  console.log('--- call back');
  const t1 = Date.now();
  await page.click('#callback');
  await page.waitForSelector('#bells tr.talking', { timeout: 10000 }).then(
    () => console.log(`--- talking after ${Date.now() - t1} ms: ${'' }`),
    () => console.log('--- callback not answered'));
  console.log(await rows());
  for (let t = 0; t < talk; t += 5000) {
    await page.waitForTimeout(5000);
    await flush();
    console.log(`--- ${await rows()}`);
    const vs = await page.textContent('#videoStats').catch(() => '');
    if (vs) console.log(`--- video: ${vs}`);
  }
  if (process.env.VIDEO_OUT) {
    const aus = await page.evaluate(() => globalThis.videoRecord);
    const fs = await import('fs');
    fs.writeFileSync(process.env.VIDEO_OUT, Buffer.concat(aus.map((a) => Buffer.from(a))));
    console.log(`--- saved ${aus.length} H.264 frames, sizes ${aus.slice(0, 20).map((a) => a.length).join(' ')}`);
  }
  if (process.env.SHOT) {
    await page.locator('#video').screenshot({ path: process.env.SHOT }).then(
      () => console.log(`--- video screenshot: ${process.env.SHOT}`),
      (e) => console.log(`--- no video screenshot: ${e.message.split('\n')[0]}`));
  }
  if (process.env.RECORD) {
    const frames = await page.evaluate(() => globalThis.voiceRecord);
    const fs = await import('fs');
    fs.writeFileSync(process.env.RECORD, JSON.stringify(frames));
    console.log(`--- recorded ${frames.length} frames to ${process.env.RECORD}`);
  }
  const end = await page.$('#bells tr.talking button.end');
  if (end) { await end.click(); console.log('--- ended'); }
}
const start = Date.now();
let rangAt = 0;
let lastRows = '';
while (Date.now() - start < seconds * 1000) {
  await page.waitForTimeout(500);
  const ans = await page.$('#bells tr.ringing button:not(.end)');
  if (ans && !rangAt) { rangAt = Date.now(); console.log(`--- ring seen: ${await rows()}`); }
  if (ans && rangAt && Date.now() - rangAt > answerAfter) { await ans.click(); console.log('--- answered'); rangAt = 0; }
  const e = await page.$('#bells tr.talking button.end');
  if (e && !ans) { await page.waitForTimeout(talk); await e.click().catch(() => {}); console.log('--- ended'); }
  await flush();
  const now = await rows();
  if (now !== lastRows) { console.log(`--- ${((Date.now() - start) / 1000).toFixed(1)} s: ${now}`); lastRows = now; }
}
await flush();
console.log(await rows());
await browser.close();
