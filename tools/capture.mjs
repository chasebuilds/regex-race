// Drive a local headless Edge or Chrome over the DevTools protocol, using only Node
// built-ins (Node 22+ has a global WebSocket). Makes the README media and checks for
// console errors. Not part of the app or the test suite. Serve docs/ first:
//   python -m http.server 8765 --bind 127.0.0.1 --directory docs
//
// node tools/capture.mjs shot <url> <out.png> [width] [height] [scale]   (env SETUP=js, DARK=1, FULL=1)
// node tools/capture.mjs hero <url> <outdir>                             (frames for the GIF)
// node tools/capture.mjs interact <url>                                  (input smoke test)
//
// GIF: hero frames at 1280x900, then ffmpeg at 12 fps:
//   ffmpeg -framerate 12 -i f%04d.png -vf "scale=960:-1:flags=lanczos,split[a][b];[a]palettegen=stats_mode=full[p];[b][p]paletteuse=dither=bayer:bayer_scale=4" hero.gif
import { spawn } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const env = process.env;
const BROWSERS = [
  env.BROWSER,
  ...[env['ProgramFiles(x86)'], env.ProgramFiles, env.LOCALAPPDATA].filter(Boolean).flatMap((root) => [
    join(root, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
    join(root, 'Google', 'Chrome', 'Application', 'chrome.exe'),
  ]),
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
].filter(Boolean);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function launch(width, height) {
  const exe = BROWSERS.find((p) => existsSync(p));
  if (!exe) throw new Error('no Chromium-based browser found; set BROWSER');
  const port = 9300 + Math.floor(Math.random() * 500);
  const profile = mkdtempSync(join(tmpdir(), 're-cap-'));
  const args = [
    '--headless=new', `--remote-debugging-port=${port}`, `--user-data-dir=${profile}`,
    '--hide-scrollbars', '--no-first-run', '--no-default-browser-check', `--window-size=${width},${height}`,
    'about:blank',
  ];
  const proc = spawn(exe, args, { stdio: 'ignore' });
  let ws;
  for (let i = 0; i < 60; i++) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
      const page = list.find((t) => t.type === 'page');
      if (page) { ws = page.webSocketDebuggerUrl; break; }
    } catch { /* not up yet */ }
    await sleep(150);
  }
  if (!ws) { proc.kill(); throw new Error('browser did not start'); }
  const sock = new WebSocket(ws);
  await new Promise((res, rej) => { sock.onopen = res; sock.onerror = rej; });
  let id = 0;
  const pending = new Map();
  const errors = [];
  sock.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.id && pending.has(msg.id)) {
      const { res, rej } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) rej(new Error(msg.error.message)); else res(msg.result);
    } else if (msg.method === 'Runtime.exceptionThrown') {
      errors.push(`exception: ${msg.params.exceptionDetails.exception?.description ?? msg.params.exceptionDetails.text}`);
    } else if (msg.method === 'Runtime.consoleAPICalled' && ['error', 'warning'].includes(msg.params.type)) {
      errors.push(`console.${msg.params.type}: ${msg.params.args.map((a) => a.value ?? a.description).join(' ')}`);
    } else if (msg.method === 'Log.entryAdded' && msg.params.entry.level === 'error') {
      errors.push(`log: ${msg.params.entry.text} ${msg.params.entry.url ?? ''}`);
    }
  };
  const send = (method, params = {}) => new Promise((res, rej) => {
    const mid = ++id;
    pending.set(mid, { res, rej });
    sock.send(JSON.stringify({ id: mid, method, params }));
  });
  await send('Runtime.enable');
  await send('Log.enable');
  await send('Page.enable');
  const close = async () => {
    try { await send('Browser.close'); } catch { /* already gone */ }
    sock.close();
    await sleep(300);
    proc.kill();
    try { rmSync(profile, { recursive: true, force: true }); } catch { /* locked, harmless */ }
  };
  return { send, close, errors };
}

async function open(b, url, width, height, scale = 1) {
  const mobile = width < 600;
  await b.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: scale, mobile });
  if (mobile) await b.send('Emulation.setTouchEmulationEnabled', { enabled: true, maxTouchPoints: 5 });
  await b.send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: env.DARK === '1' ? 'dark' : 'light' }] });
  await b.send('Page.navigate', { url });
  for (let i = 0; i < 200; i++) {
    const r = await b.send('Runtime.evaluate', { expression: 'document.documentElement.dataset.ready === "1"', returnByValue: true });
    if (r.result.value) break;
    await sleep(100);
  }
  await sleep(400);
}

const evaluate = async (b, expression) => {
  const r = await b.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  if (r.exceptionDetails) throw new Error(`eval failed: ${r.exceptionDetails.exception?.description ?? r.exceptionDetails.text}`);
  return r.result.value;
};

async function shot(b, out) {
  // a heavy repaint (the corpus table under backdrop blur) can make one capture fail
  for (let attempt = 0; ; attempt++) {
    try {
      const r = await b.send('Page.captureScreenshot', { format: 'png' });
      writeFileSync(out, Buffer.from(r.data, 'base64'));
      return;
    } catch (err) {
      if (attempt >= 3) throw err;
      await sleep(400);
    }
  }
}

const mouse = (b, type, x, y, buttons = 0) => b.send('Input.dispatchMouseEvent', { type, x, y, button: type === 'mouseMoved' ? 'none' : 'left', buttons, clickCount: 1 });
const key = async (b, k) => {
  await b.send('Input.dispatchKeyEvent', { type: 'keyDown', key: k, text: k.length === 1 ? k : undefined });
  await b.send('Input.dispatchKeyEvent', { type: 'keyUp', key: k });
};
const [mode, url, ...rest] = process.argv.slice(2);
const report = (b) => console.log(b.errors.length ? b.errors.join('\n') : 'no console errors');
if (mode === 'shot') {
  const [out, w = '1280', h = '720', scale = '1'] = rest;
  const b = await launch(Number(w), Number(h));
  await open(b, url, Number(w), Number(h), Number(scale));
  if (env.SETUP) { await evaluate(b, env.SETUP); await sleep(Number(env.WAIT ?? 700)); }
  if (env.FULL === '1') {
    const H = await evaluate(b, 'Math.ceil(document.documentElement.scrollHeight)');
    await b.send('Emulation.setDeviceMetricsOverride', { width: Number(w), height: H, deviceScaleFactor: Number(scale), mobile: Number(w) < 600 });
    await sleep(500);
  }
  await shot(b, out);
  if (env.EVAL) console.log('eval:', await evaluate(b, env.EVAL));
  report(b);
  await b.close();
} else if (mode === 'hero') {
  // the default pattern racing to the kill line, typing a new pattern, swapping in the
  // verified rewrite, then the corpus scoreboard
  const [outdir] = rest;
  mkdirSync(outdir, { recursive: true });
  const W = 1280;
  const H = 900;
  const b = await launch(W, H);
  await open(b, url, W, H);
  let k = 0;
  const frame = async (n = 1) => { for (let i = 0; i < n; i++) await shot(b, join(outdir, `f${String(k++).padStart(4, '0')}.png`)); };
  const ease = (x) => (x < 0.5 ? 2 * x * x : 1 - (-2 * x + 2) ** 2 / 2);
  const glide = async (x0, y0, x1, y1, n = 6) => { for (let i = 1; i <= n; i++) { await mouse(b, 'mouseMoved', x0 + (x1 - x0) * ease(i / n), y0 + (y1 - y0) * ease(i / n)); await sleep(20); await frame(); } };
  const click = async (x, y) => { await mouse(b, 'mousePressed', x, y, 1); await mouse(b, 'mouseReleased', x, y); };
  const center = (sel) => evaluate(b, `(() => { const r = document.querySelector(${JSON.stringify(sel)}).getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()`);
  const racing = () => evaluate(b, 'window.__rr.state.race?.running === true');
  const untilDone = async (max) => { for (let i = 0; i < max; i++) { await frame(); await sleep(40); if (i > 4 && !(await racing())) break; } };
  await evaluate(b, 'scrollTo(0, 0); window.__rr.startRace()');
  await untilDone(60);
  await frame(10);
  let p = await center('#pat');
  await glide(640, 360, p.x, p.y, 6);
  await click(p.x, p.y);
  await evaluate(b, "document.getElementById('pat').select()");
  for (const ch of String.raw`^(\d+)*x`) {
    await b.send('Input.insertText', { text: ch });
    await sleep(60);
    await frame();
  }
  await sleep(500);
  await untilDone(60);
  await frame(8);
  await evaluate(b, "document.querySelector('[data-use=\"0\"]').scrollIntoView({ block: 'center' })");
  await sleep(250);
  await frame(4);
  p = await center('[data-use="0"]');
  await glide(640, 300, p.x, p.y, 6);
  await click(p.x, p.y);
  await sleep(300);
  await evaluate(b, 'scrollTo({ top: 0 })');
  await sleep(200);
  await untilDone(50);
  await frame(12);
  p = await center('.dock button[data-view="corpus"]');
  await glide(640, 400, p.x, p.y, 6);
  await click(p.x, p.y);
  await sleep(700);
  await frame(22);
  console.log(`${k} frames`);
  report(b);
  await b.close();
} else if (mode === 'interact') {
  const [w = '1280', h = '800'] = rest;
  const b = await launch(Number(w), Number(h));
  await open(b, url, Number(w), Number(h));
  const res = await evaluate(b, `(async () => {
    const wait = (ms) => new Promise((r) => setTimeout(r, ms));
    const out = {};
    for (const v of ['corpus', 'how', 'play']) {
      document.querySelector('.dock button[data-view="' + v + '"]').click();
      await wait(400);
      out[v] = document.querySelector('#stage').innerText.length;
      out[v + '_overflow'] = document.documentElement.scrollWidth > innerWidth + 1;
    }
    const pat = document.getElementById('pat');
    for (const p of ['(', '(a+)+b', '\\\\s+$', '^\\\\d+$', '(?<=a)b+$', '(a)\\\\1+$', '']) {
      pat.value = p; pat.dispatchEvent(new Event('input', { bubbles: true })); await wait(60);
    }
    out.examples = document.querySelectorAll('.ex').length;
    for (const x of document.querySelectorAll('.ex')) { x.click(); await wait(40); }
    for (const f of ['python', 'generic']) { document.querySelector('[data-flavor="' + f + '"]').click(); await wait(60); }
    for (const c of ['250', '3000', '1000']) { document.querySelector('[data-cap="' + c + '"]').click(); await wait(40); }
    window.__rr.setPattern('(a+)+b', false); await wait(100);
    window.__rr.startRace(); await wait(2500);
    out.killed = !!window.__rr.state.race?.lanes.orig?.killed;
    location.hash = 'corpus'; await wait(500);
    for (const f of ['miss', 'exponential', 'polynomial', 'safe', 'all']) { document.querySelector('[data-filter="' + f + '"]').click(); await wait(60); }
    out.rows = document.querySelectorAll('tbody tr').length;
    out.parity = document.getElementById('parity').textContent;
    document.getElementById('theme').click(); await wait(150);
    out.theme = document.documentElement.dataset.theme;
    return JSON.stringify(out);
  })()`);
  console.log('state:', res);
  report(b);
  await b.close();
} else {
  console.error('usage: capture.mjs shot|hero|interact <url> ...');
  process.exit(2);
}
