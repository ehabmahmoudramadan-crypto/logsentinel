import puppeteer from 'puppeteer-core';
const url = 'http://localhost:4173/';
const browser = await puppeteer.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox'], defaultViewport: null });
const errors = [];
for (const [name, width, height] of [['1440', 1440, 900], ['768', 768, 1000], ['390', 390, 844]]) {
  const page = await browser.newPage();
  page.on('pageerror', (e) => errors.push(`${name}: ${e}`));
  await page.setViewport({ width, height });
  await page.goto(url, { waitUntil: 'networkidle0' });
  await page.waitForSelector('.hero');
  await new Promise((r) => setTimeout(r, 900));
  await page.screenshot({ path: `/downloads/shots/w${name}.png`, fullPage: name !== '1440' });
  if (name === '390') {
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    console.log('390 horizontal overflow px:', overflow);
  }
  await page.close();
}
console.log('errors:', errors.length ? errors : 'none');
await browser.close();
