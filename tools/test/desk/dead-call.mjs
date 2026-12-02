// A doorbell that dies in a call. Start it, make the doorbell ring;
// it is answered after 2 s: stop the doorbell a few seconds later (see
// ../README.md). Expected: IN CALL, then "doorbell gone: no voice" 11 to
// 12 s after the doorbell stopped.
import { desk, until, watch, click, logLines } from './common.mjs';

const { browser, page } = await desk({ media: true });
await until(page, /RINGING/);
await watch(page, 2000);
await click(page, 'Answer');
await watch(page, Number(process.env.WATCH_S || 60) * 1000);
await logLines(page, /answer|end |ended|stopped|lost|gone/);
await browser.close();
