#!/usr/bin/env node
// Prueba de renderizado: sirve la carpeta, abre index.html en Chrome sin interfaz
// a varios anchos y falla si hay errores de JavaScript, archivos que no cargan
// o contenido que se sale de la pantalla.
//
// Uso: node scripts/smoke-test.mjs
// Chrome: se toma de la variable CHROME_PATH o de las rutas habituales.
// Las capturas quedan en smoke-shots/ (ignorado por git).
import http from 'node:http';
import { existsSync, mkdirSync, readFile } from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const OUT = path.join(ROOT, 'smoke-shots');
const WIDTHS = [390, 768, 1440];
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.webp': 'image/webp', '.jpg': 'image/jpeg', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };

function findChrome() {
  const candidates = [
    process.env.CHROME_PATH,
    '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', // quality-check: allow
    'C:/Program Files/Google/Chrome/Application/chrome.exe', // quality-check: allow
    'C:/Program Files (x86)/Google/Chrome/Application/chrome.exe', // quality-check: allow
    'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe', // quality-check: allow
  ];
  return candidates.find((p) => p && existsSync(p));
}

let puppeteer;
try {
  puppeteer = (await import('puppeteer-core')).default;
} catch {
  console.error('✖ Falta puppeteer-core. Ejecuta: npm install');
  process.exit(1);
}
const chrome = findChrome();
if (!chrome) {
  console.error('✖ No se encontró Chrome. Define CHROME_PATH con la ruta del navegador.');
  process.exit(process.env.CI ? 1 : 2);
}

const server = http.createServer((req, res) => {
  let p = decodeURIComponent(req.url.split('?')[0]);
  if (p.endsWith('/')) p += 'index.html';
  const file = path.normalize(path.join(ROOT, p));
  if (!file.startsWith(ROOT)) { res.writeHead(403); return res.end(); }
  readFile(file, (err, data) => {
    if (err) { res.writeHead(404); return res.end('not found'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream' });
    res.end(data);
  });
});
await new Promise((r) => server.listen(0, '127.0.0.1', r)); // quality-check: allow
const base = `http://127.0.0.1:${server.address().port}/`; // quality-check: allow

mkdirSync(OUT, { recursive: true });
const browser = await puppeteer.launch({ executablePath: chrome, headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] });
const failures = [];

try {
  for (const width of WIDTHS) {
    const page = await browser.newPage();
    const problems = [];
    page.on('pageerror', (e) => problems.push(`error de JavaScript: ${e.message}`));
    page.on('console', (m) => { if (m.type() === 'error') problems.push(`error en consola: ${m.text()}`); });
    page.on('requestfailed', (r) => { if (r.url().startsWith(base)) problems.push(`no cargó: ${r.url().slice(base.length)}`); });
    page.on('response', (r) => { if (r.url().startsWith(base) && r.status() >= 400) problems.push(`HTTP ${r.status()}: ${r.url().slice(base.length)}`); });

    await page.emulateMediaFeatures([{ name: 'prefers-reduced-motion', value: 'reduce' }]);
    await page.setViewport({ width, height: 900, isMobile: width < 800, hasTouch: width < 800 });
    await page.goto(base, { waitUntil: 'networkidle0', timeout: 60000 });
    await page.waitForFunction(() => document.querySelector('#inicio h1'), { timeout: 15000 }).catch(() => problems.push('la página no llegó a renderizar el hero (#inicio h1)'));
    await new Promise((r) => setTimeout(r, 1000));

    const info = await page.evaluate(() => {
      const d = document.documentElement;
      const broken = [...document.images].filter((i) => i.complete && i.naturalWidth === 0 && !i.src.startsWith('data:')).map((i) => i.getAttribute('src'));
      return { scrollW: d.scrollWidth, clientW: d.clientWidth, height: d.scrollHeight, title: document.title, broken };
    });
    if (info.scrollW > info.clientW + 1) problems.push(`hay contenido que se sale de la pantalla (ancho ${info.scrollW}px > ${info.clientW}px)`);
    if (info.broken.length) problems.push(`imágenes rotas: ${info.broken.join(', ')}`);
    if (!info.title) problems.push('el documento no tiene título');

    await page.screenshot({ path: path.join(OUT, `home-${width}.png`) });
    console.log(`${problems.length ? '✖' : '✔'} ${width}px · alto ${info.height}px · ${problems.length} problema(s)`);
    for (const p of problems) console.log(`   - ${p}`);
    failures.push(...problems.map((p) => `${width}px: ${p}`));
    await page.close();
  }
} finally {
  await browser.close();
  server.close();
}

console.log(failures.length ? `\n✖ Prueba de renderizado falló (${failures.length} problema(s)).` : '\n✔ Prueba de renderizado aprobada.');
process.exit(failures.length ? 1 : 0);
