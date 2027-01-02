// "Every way it tries": plays back a walk. One thin row per way the engine read the text,
// each block in its own colour, so the rows pile up into a woven pattern.
import { attackText, firstSize, walk } from './walk.js';

const COLORS = ['--me', '--warn', '--info', '--plum'];
const PLAY_MS = 5200;
const MAX_CHARS = 26;
const reduced = matchMedia('(prefers-reduced-motion: reduce)');
const esc = (s) => s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
const glyph = (c) => (c === ' ' ? '\u2423' : c === '\n' ? '\u21b5' : c === '\t' ? '\u21e5' : c);
const num = (n) => n.toLocaleString('en-US');

export const weaveHTML = `<section class="card weave solid-read" aria-label="Every way it tries">
  <div class="row between"><h2>Every way it tries</h2><div class="row tight">
    <button class="btn ghost small" type="button" data-weave="less" aria-label="Take one repeat away">\u2212</button>
    <button class="btn ghost small" type="button" data-weave="more">+ one more</button>
    <button class="btn small" type="button" data-weave="play" aria-label="Replay"><svg viewBox="0 0 24 24" fill="currentColor"><path d="M7 4.5v15l12-7.5z"/></svg></button></div></div>
  <div class="cells" id="wCells" aria-hidden="true"></div>
  <canvas id="wCanvas" aria-hidden="true"></canvas>
  <input type="range" id="wRange" min="1" value="1" aria-label="Way number">
  <p class="wtext" id="wText"></p>
</section>`;

const w = { spec: null, k: 1, res: null, fix: null, grew: null, at: 0, raf: 0, t0: 0, key: '' };
const el = (id) => document.getElementById(id);

/** Point the card at a pattern. `fix` is the verified rewrite, or null. */
export function setWeave(spec) {
  const key = JSON.stringify(spec);
  if (key === w.key && w.res) {
    compute();
    render(w.at);
    return;
  }
  w.key = key;
  w.spec = spec;
  w.grew = null;
  w.res = null;
  cancelAnimationFrame(w.raf);
  w.raf = 0;
  if (!spec) return;
  w.k = firstSize(spec.pattern, spec.flags, spec.attack);
  compute();
  play();
}

function compute() {
  const text = attackText(w.spec.attack, w.k);
  w.chars = Array.from(text);
  w.res = walk(w.spec.pattern, w.spec.flags, text);
  w.fix = w.spec.fix ? walk(w.spec.fix, w.spec.flags, text, { keep: 1 }) : null;
  const range = el('wRange');
  if (range) {
    range.max = Math.max(1, w.res.ways.length);
    range.disabled = w.res.ways.length < 2;
  }
  document.querySelector('[data-weave="less"]')?.toggleAttribute('disabled', w.k <= 1);
  document.querySelector('[data-weave="more"]')?.toggleAttribute('disabled', Array.from(attackText(w.spec.attack, w.k + 1)).length > MAX_CHARS);
}

function resize(by) {
  const before = w.res;
  w.k += by;
  compute();
  w.grew = by > 0 && !before.over && !w.res.over && before.total ? w.res.total / before.total : null;
  play();
}

function play() {
  cancelAnimationFrame(w.raf);
  w.raf = 0;
  const n = w.res.ways.length;
  if (reduced.matches || n < 2) {
    render(n);
    return;
  }
  w.t0 = 0;
  w.raf = requestAnimationFrame(tick);
}

// Slow at first so each split can be read, then faster and faster: equal time per doubling.
function tick(now) {
  w.raf = 0;
  if (!el('wCanvas')) return;
  w.t0 ||= now;
  const n = w.res.ways.length;
  const t = Math.min(1, (now - w.t0) / Math.min(PLAY_MS, 500 + n * 130));
  render(Math.max(1, Math.round(n ** t)));
  if (t < 1) w.raf = requestAnimationFrame(tick);
}

function render(at) {
  const canvas = el('wCanvas');
  if (!canvas || !w.res) return;
  const { ways, total, over, matched } = w.res;
  const n = ways.length;
  w.at = Math.min(Math.max(at, n ? 1 : 0), n);
  const len = w.chars.length;
  const way = ways[w.at - 1];
  const styles = getComputedStyle(document.documentElement);
  const colors = COLORS.map((c) => styles.getPropertyValue(c).trim());

  const block = (i) => (!way || i < way.start ? -1 : way.cuts.findIndex((c) => i < c));
  el('wCells').style.setProperty('--n', len);
  el('wCells').innerHTML = w.chars.map((c, i) => {
    const b = block(i);
    const ends = b >= 0 ? `${i === way.start || way.cuts[b - 1] === i ? ' s' : ''}${way.cuts[b] === i + 1 ? ' e' : ''}` : ' off';
    return `<i class="${ends.trim()}"${b >= 0 ? ` style="--c:var(${COLORS[b % COLORS.length]})"` : ''}>${esc(glyph(c))}</i>`;
  }).join('');

  const dpr = Math.min(devicePixelRatio || 1, 2);
  const W = Math.round(canvas.clientWidth * dpr);
  const H = Math.round(canvas.clientHeight * dpr);
  if (canvas.width !== W || canvas.height !== H) {
    canvas.width = W;
    canvas.height = H;
  }
  const g = canvas.getContext('2d');
  g.clearRect(0, 0, W, H);
  if (n) {
    // few ways: thick rows with gaps. More ways than pixels: every pixel row shows one of them.
    const rowH = Math.min(H / n, 12 * dpr);
    const rows = Math.min(n, H);
    const gap = rowH >= 5 * dpr ? dpr : 0;
    const colW = W / len;
    for (let r = 0; r < rows; r++) {
      const idx = Math.floor((r * n) / rows);
      if (idx >= w.at) break;
      const row = ways[idx];
      const y0 = Math.round(r * (rows < n ? 1 : rowH));
      const y1 = rows < n ? y0 + 1 : Math.round((r + 1) * rowH);
      let from = row.start;
      row.cuts.forEach((c, b) => {
        const x0 = Math.round(from * colW);
        g.fillStyle = colors[b % colors.length];
        g.fillRect(x0 + dpr, y0, Math.round(c * colW) - x0 - 2 * dpr, Math.max(1, y1 - y0 - gap));
        from = c;
      });
    }
    const y = Math.min(H - 2 * dpr, Math.round(((w.at - 0.5) * Math.min(H, rowH * n)) / n));
    g.fillStyle = styles.getPropertyValue('--ink').trim();
    g.fillRect(0, y, W, Math.max(1, dpr));
  }

  const range = el('wRange');
  range.value = w.at;
  range.setAttribute('aria-valuetext', `way ${w.at} of ${n}`);
  const count = `${over ? 'over ' : ''}${num(total)}`;
  const done = w.at === n;
  let text;
  if (!n) text = 'The pattern gives up without reading a single letter.';
  else if (!done) text = `Way <b>${num(w.at)}</b> of ${count}`;
  else {
    text = `<b>${count}</b> ${total === 1 ? 'way' : 'ways'} tried${matched ? ' before it matched' : ', then it gave up'}.`;
    if (w.grew) text += ` One more repeat made that <b>\u00d7${w.grew.toFixed(w.grew < 1.95 ? 2 : 1)}</b>.`;
    if (w.fix && !w.fix.over) text += ` <span class="good">The rewrite needs ${num(w.fix.total)}.</span>`;
    if (total > n) text += ` Showing the first ${num(n)}.`;
  }
  el('wText').innerHTML = text;
}

function scrub(at) {
  cancelAnimationFrame(w.raf);
  w.raf = 0;
  render(at);
}

/** One set of listeners on the page, since the card is re-created with the view. */
export function bindWeave(root) {
  root.addEventListener('click', (e) => {
    const act = e.target.closest('[data-weave]')?.dataset.weave;
    if (!act || !w.res) return;
    if (act === 'play') play();
    else resize(act === 'more' ? 1 : -1);
  });
  root.addEventListener('input', (e) => {
    if (e.target.id === 'wRange' && w.res) scrub(+e.target.value);
  });
  const point = (e) => {
    if (e.target.id !== 'wCanvas' || !w.res?.ways.length) return;
    if (e.pointerType !== 'mouse' && e.type === 'pointermove' && !e.buttons) return;
    const n = w.res.ways.length;
    const box = e.target.getBoundingClientRect();
    const used = Math.min(box.height, n * 12);
    scrub(Math.ceil(((e.clientY - box.top) / used) * n));
  };
  root.addEventListener('pointerdown', point);
  root.addEventListener('pointermove', (e) => {
    if (!w.raf) point(e); // moving across the card does not cut the playback short
  });
  addEventListener('resize', () => render(w.at));
  new MutationObserver(() => render(w.at)).observe(document.documentElement, { attributeFilter: ['data-theme'] });
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => render(w.at));
}
