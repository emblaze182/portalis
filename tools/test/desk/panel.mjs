// Check and Settings: prints the doorbell list, the settings panel's
// information and the desk's log. TEST=1 also starts a test call.
import { desk, logLines } from './common.mjs';

const { browser, page } = await desk();
await page.waitForTimeout(2000);
await page.click('#check');
await page.waitForTimeout(2000);
const rows = await page.$$eval('#bells tbody tr', (t) => t.map((x) => x.innerText.replace(/\s+/g, ' ')));
console.log('rows: ' + rows.join(' | '));
await page.click('#bells tbody tr button:has-text("Settings")');
await page.waitForTimeout(6000);
if (process.env.TEST === '1') {
  console.log('before: ' + await page.textContent('#setTestInfo'));
  await page.click('#setTestNow');
  await page.waitForTimeout(27000);
}
for (const id of ['setInfo', 'setRecord', 'setTestInfo', 'setNote']) {
  const e = await page.$('#' + id);
  console.log(`${id}: ${e ? (await e.textContent()).replace(/\s+/g, ' ') : '-'}`);
}
await logLines(page, /./);
await browser.close();
