// A ring whose doorbell dies. Start it, make the doorbell ring, then
// stop the doorbell (see ../README.md). Expected: RINGING, then "ring
// stopped: doorbell silent" 15 s after its last ring repeat, or "doorbell
// gone" once the relay drops it.
import { desk, until, watch, logLines } from './common.mjs';

const { browser, page } = await desk();
await until(page, /RINGING/);
await watch(page, Number(process.env.WATCH_S || 60) * 1000);
await logLines(page, /ring|signals|stopped|end /);
await browser.close();
