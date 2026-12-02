// A ring answered, ended, then a callback. Start it, then make the doorbell
// ring within 20 s (its console: `ring`).
import { desk, until, watch, click, logLines } from './common.mjs';

const { browser, page } = await desk({ media: true });
await until(page, /RINGING/);
await watch(page, 2000);
await click(page, 'Answer');
await watch(page, 6000);
await click(page, 'End');
await watch(page, 3000);
await click(page, 'Call back');
await watch(page, 6000);
await click(page, 'End');
await watch(page, 2000);
await logLines(page, / ring | answer | call | end |pictures|webcam/);
await browser.close();
