// Answering: first a normal ring, answered and ended after 8 s (the
// call must stay up); then a second ring, answered 5 s after it starts: stop
// the doorbell in those 5 s (see ../README.md). Expected for the second:
// IN CALL, `answer` sent again after 2 s, then "no response from the
// doorbell" after 4 s, and no `end` sent.
import { desk, until, watch, click, logLines } from './common.mjs';

const { browser, page } = await desk({ media: true });
await until(page, /RINGING/);
await watch(page, 2000);
await click(page, 'Answer');
await watch(page, 8000);
await click(page, 'End');
await watch(page, 3000);
console.log('--- second ring: stop the doorbell before the answer');
await until(page, /RINGING/);
await watch(page, 5000);
await click(page, 'Answer');
await watch(page, 12000);
await logLines(page, /answer|end |stopped|listen|given up/);
await browser.close();
