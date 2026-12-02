// Renders portalis.svg to portalis.png (400 x 300) in headless Chromium,
// with its Google fonts, so the device shows what the browser shows.
//   docker run --rm -v "$PWD/tools/logo:/l" mcr.microsoft.com/playwright:v1.49.0-jammy \
//     sh -c 'mkdir /w && cd /w && npm i --silent playwright@1.49.0 && cp /l/render.mjs . && node render.mjs'
// Then: python3 tools/logo/to_c.py
import { chromium } from 'playwright';
import { readFileSync } from 'node:fs';

const svg = readFileSync('/l/portalis.svg', 'utf8');
const html = `<!doctype html><html><head>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@700&family=Inter:wght@600&display=block">
<style>html,body{margin:0;background:#1A1E24}svg{display:block}</style></head>
<body>${svg}</body></html>`;

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 400, height: 300 }, deviceScaleFactor: 1 });
await page.setContent(html, { waitUntil: 'networkidle' });
await page.evaluate(() => document.fonts.ready);
const ok = await page.evaluate(() => document.fonts.check('700 40px "Space Grotesk"') && document.fonts.check('600 13px Inter'));
if (!ok) throw new Error('fonts not loaded');
await page.locator('svg').screenshot({ path: '/l/portalis.png' });
await browser.close();
console.log('written portalis.png');
