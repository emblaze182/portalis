// A ring answered and held for WATCH_S (default 30) seconds, then ended.
// NOMIC=1: the desk has no microphone and sends silence. Expected:
// IN CALL for the whole time. To test a desk that dies: stop this test's
// container in the call (`docker kill` it); the doorbell must break the
// call by the attention rule, within 31 s, and ring again.
import { desk, until, watch, click, logLines } from './common.mjs';

const { browser, page } = await desk({ media: process.env.NOMIC !== '1' });
await until(page, /RINGING/);
await watch(page, 2000);
await click(page, 'Answer');
await watch(page, Number(process.env.WATCH_S || 30) * 1000);
await click(page, 'End');
await watch(page, 2000);
await logLines(page, /voice: (no microphone|call ended|this browser)|end |ended|gone|lost/);
await browser.close();
