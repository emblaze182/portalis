// Renders speak.svg to speak.png (68 x 68) in headless Chromium, as
// tools/logo/render.mjs does for the logo.
//   docker run --rm -v "$PWD/tools/speak:/l" mcr.microsoft.com/playwright:v1.49.0-jammy \
//     sh -c 'mkdir /w && cd /w && npm i --silent playwright@1.49.0 && cp /l/render.mjs . && node render.mjs'
// Then: python3 tools/speak/to_c.py
import { chromium } from 'playwright';
import { readFileSync } from 'node:fs';

const svg = readFileSync('/l/speak.svg', 'utf8');
const html = `<!doctype html><html><head><style>html,body{margin:0;background:#000}svg{display:block}</style></head>
<body>${svg}</body></html>`;
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 68, height: 68 }, deviceScaleFactor: 1 });
await page.setContent(html);
await page.locator('svg').screenshot({ path: '/l/speak.png' });
await browser.close();
console.log('written speak.png');
