// The playground: analyze as you type, race the attack in a killable Web Worker, show the
// culprit span, the parse tree and the verified rewrite racing next to the original.
import { analyze, toPlain } from './analyze.js';
import { compileJS, suggest, toJS } from './rewrite.js';
import { parse } from './parser.js';
import { bindWeave, setWeave, weaveHTML } from './weave.js';

const $ = (s, el = document) => el.querySelector(s);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const stage = $('#stage');
const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;

const EXAMPLES = [
  { p: '(a+)+b', label: 'nested plus' },
  { p: '^(\\w+\\s?)*$', label: 'word list' },
  { p: '^(a|aa)+$', label: 'overlapping branches' },
  { p: '\\s+$', label: 'trailing spaces' },
  { p: '^\\d*\\d*x', label: 'two loops' },
  { p: '^(.|\\s)*x', label: 'dot or space' },
  { p: '^([a-z]|[a-z0-9])+$', label: 'overlapping classes' },
  { p: '^\\w+(?:[-.]\\w+)*$', label: 'safe: dotted name' },
  { p: '^[^@\\s]+@[^@\\s]+$', label: 'safe: email' },
];
const COLOR = { exponential: 'var(--me)', polynomial: 'var(--warn)', safe: 'var(--good)', error: 'var(--ink-3)' };
const EXP_KS = Array.from({ length: 24 }, (_, i) => 2 + i * 2);
const POLY_KS = [250, 500, 1000, 2000, 4000, 8000, 16000, 32000, 64000, 128000];

const state = {
  pattern: EXAMPLES[0].p,
  flags: { i: false, s: false, m: false },
  flavor: 'generic',
  cap: 1000,
  rep: null,
  view: 'play',
  hover: null,
  race: null,
  corpus: null,
  filter: 'all',
};

function flagStr() {
  return Object.keys(state.flags).filter((k) => state.flags[k]).join('');
}

function toast(msg) {
  const t = $('#toast');
  t.textContent = msg;
  t.classList.add('on');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => t.classList.remove('on'), 1600);
}

// ---- analysis -------------------------------------------------------------------------

function runAnalysis() {
  state.rep = analyze(state.pattern, flagStr(), { flavor: state.flavor, rewrites: true, suggest, possessive: state.flavor === 'python' });
  return state.rep;
}

function shown(rep) {
  const chars = Array.from(state.pattern);
  const [s, e] = rep.span ?? [-1, -1];
  const [hs, he] = state.hover ?? [-1, -1];
  let out = '';
  chars.forEach((c, i) => {
    const cls = [i >= s && i < e ? 'bad' : '', i >= hs && i < he ? 'hl' : ''].filter(Boolean).join(' ');
    out += cls ? `<span class="${cls}">${esc(c)}</span>` : esc(c);
  });
  return out || '<span class="label">(empty pattern)</span>';
}

function verdictCard(rep) {
  if (rep.verdict === 'error') {
    return `<section class="card verdict solid-read"><h2>Verdict</h2><div class="big">Does not parse</div><p class="errline">${esc(rep.error)}</p></section>`;
  }
  const cls = { exponential: 'exp', polynomial: 'poly', safe: 'safe' }[rep.verdict];
  const head = { exponential: 'Exponential', polynomial: 'Polynomial', safe: 'Linear' }[rep.verdict];
  const atk = rep.attack ? attackHTML(rep.attack) : '';
  const notes = rep.notes.length ? `<ul class="notes">${rep.notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>` : '';
  return `<section class="card verdict ${cls}" aria-label="Verdict">
    <div class="row between"><h2>Verdict</h2><span class="pill ${rep.severity}">${rep.severity === 'none' ? 'safe' : 'severity ' + rep.severity}</span></div>
    <div><div class="big">${head}</div><div class="cx">${supPow(rep.complexity)} on a failing input${rep.proven ? '' : ', not proven'}</div></div>
    <p>${inlineCode(rep.explain)}</p>
    ${atk}${notes}
  </section>`;
}

const supPow = (c) => esc(c).replace(/\^(\w+)/, '<sup>$1</sup>');

function inlineCode(text) {
  return esc(text).replace(/`([^`]+)`/g, '<code>$1</code>');
}

function vis(s) {
  return s.replace(/\n/g, '\\n').replace(/\t/g, '\\t').replace(/ /g, '\u2423');
}

function attackHTML(a) {
  const parts = [];
  if (a.prefix) parts.push(`<b>${esc(vis(a.prefix))}</b>`);
  a.pumps.forEach(([p, g]) => {
    parts.push(`<b class="pump">${esc(vis(p))}<sup>\u00d7n</sup></b>`);
    if (g) parts.push(`<b>${esc(vis(g))}</b>`);
  });
  if (a.suffix) parts.push(`<b>${esc(vis(a.suffix))}</b>`);
  return `<div><div class="label" style="margin-bottom:6px">Attack string, checked to fail for every n</div><div class="attack">${parts.join('<span class="op">+</span>')}</div></div>`;
}

const KIND = (n) => {
  switch (n.kind) {
    case 'char': return 'char';
    case 'seq': return 'sequence';
    case 'alt': return 'either';
    case 'repeat': return `repeat ${n.min}..${n.max === null ? '\u221e' : n.max}${n.mode === 'greedy' ? '' : ' ' + n.mode}`;
    case 'group': return n.index ? `group ${n.name ? n.name : '#' + n.index}` : 'group';
    case 'atomic': return 'atomic';
    case 'look': return `look${n.behind ? 'behind' : 'ahead'}${n.negate ? ' not' : ''}`;
    case 'assert': return 'anchor';
    case 'backref': return `backref #${n.ref}`;
    default: return 'empty';
  }
};

function treeHTML(rep) {
  if (!rep.rx) return '<p class="empty">No tree: the pattern does not parse.</p>';
  const text = (n) => rep.rx.text(n);
  const node = (n) => {
    const cul = n.id === rep.culprit || rep.loops.includes(n.id) ? ' culprit' : '';
    const kids = n.kind === 'char' || n.kind === 'assert' || n.kind === 'backref' ? [] : n.items;
    return `<li><span class="n${cul}" tabindex="0" data-s="${n.start}" data-e="${n.end}"><span class="kind">${esc(KIND(n))}</span><span class="src">${esc(text(n) || '\u2205')}</span></span>${kids.length ? `<ul>${kids.map(node).join('')}</ul>` : ''}</li>`;
  };
  return `<ul class="tree">${node(rep.rx.root)}</ul>`;
}

function rewritesHTML(rep) {
  if (rep.verdict === 'safe') return '<p class="empty">Nothing to fix: no loop can be pumped into a failing match.</p>';
  if (rep.verdict === 'error') return '<p class="empty">Fix the syntax first.</p>';
  if (!rep.proven) return '<p class="empty">No rewrite offered: lookaround or backreferences make the analysis approximate.</p>';
  if (!rep.rewrites.length) return '<p class="empty">None of the known rewrites passed verification for this pattern.</p>';
  return `<div class="rewrites">${rep.rewrites.map((r, i) => `<div class="card rw solid-read">
      <div class="row between"><span class="pat">${esc(r.pattern)}</span><span class="pill none cxp"><span>${supPow(r.complexity)}</span></span></div>
      <p>${inlineCode(r.why)}. Same match or no match as the original on ${r.checked} strings, attack strings included.</p>
      <div class="row"><button class="btn ghost" type="button" data-use="${i}">Use this pattern</button>${i === 0 ? '<span class="label">racing in green below</span>' : ''}</div>
    </div>`).join('')}</div>`;
}

// ---- views ------------------------------------------------------------------------------

function playView() {
  const rep = state.rep ?? runAnalysis();
  return `<div class="head"><div><h1>Will this regex hang your server?</h1>
      <p class="sub">Type a pattern. The analyzer looks for loops that can read the same text more than one way, builds an input that makes the match fail slowly, then races it in a worker that is killed at the time cap.</p></div>
      <span class="tag" id="engineTag">${state.flavor === 'generic' ? 'model: JavaScript engines' : 'model: Python re'}</span></div>
    <section class="card entry solid-read">
      <label class="sr" for="pat">Regular expression</label>
      <div class="field"><span class="slash">/</span><input id="pat" spellcheck="false" autocomplete="off" autocapitalize="off" value="${esc(state.pattern)}"><span class="slash">/</span>
        <div class="flags" role="group" aria-label="Flags">${['i', 's', 'm'].map((f) => `<button type="button" data-flag="${f}" aria-pressed="${state.flags[f]}" title="${{ i: 'ignore case', s: 'dot matches newline', m: 'multiline anchors' }[f]}">${f}</button>`).join('')}</div></div>
      <div class="label">The part that backtracks is underlined.</div>
      <div class="show ${rep.verdict === 'polynomial' ? 'poly' : ''}" id="show">${shown(rep)}</div>
      <div class="row between"><div class="examples" role="group" aria-label="Examples">${EXAMPLES.map((x, i) => `<button class="ex${x.p === state.pattern ? ' on' : ''}" type="button" data-ex="${i}" title="${esc(x.label)}"><i style="--c:${COLOR[analyzeQuick(x.p)]}"></i>${esc(x.p)}</button>`).join('')}</div>
        <div class="seg" role="group" aria-label="Engine model"><button type="button" data-flavor="generic" aria-pressed="${state.flavor === 'generic'}">JavaScript</button><button type="button" data-flavor="python" aria-pressed="${state.flavor === 'python'}">Python re</button></div></div>
    </section>
    <div class="grid">
      <div class="col"><div id="verdict">${verdictCard(rep)}</div><div id="weave">${weaveHTML}</div></div>
      <section class="card race solid-read" aria-label="Timing race">
        <div class="row between"><h2>Race: match time vs input length</h2>
          <div class="row"><div class="seg" role="group" aria-label="Time cap">${[250, 1000, 3000].map((c) => `<button type="button" data-cap="${c}" aria-pressed="${state.cap === c}">${c < 1000 ? c + ' ms' : c / 1000 + ' s'}</button>`).join('')}</div>
          <button class="btn" type="button" id="raceBtn"><svg viewBox="0 0 24 24" fill="currentColor"><path d="M7 4.5v15l12-7.5z"/></svg>Race</button></div></div>
        <svg class="chart" id="chart" viewBox="0 0 640 260" role="img" aria-label="Match time chart"></svg>
        <div class="legend"><span><i class="sw" style="--c:var(--me)"></i>original</span><span><i class="sw" style="--c:var(--good)"></i>verified rewrite</span><span><i class="sw" style="--c:var(--me);height:2px;opacity:.6"></i>kill switch (worker terminated)</span></div>
        <div class="score" id="score"></div>
        <div class="status" id="status" role="status" aria-live="polite"></div>
      </section>
    </div>
    <div class="two">
      <section class="card pad solid-read"><div class="row between" style="margin-bottom:10px"><h2>Parse tree</h2><span class="label">hover a node to see its text</span></div><div id="tree">${treeHTML(rep)}</div></section>
      <section class="card pad solid-read"><div class="row between" style="margin-bottom:10px"><h2>Verified rewrites</h2><span class="label">same match or no match, lower complexity</span></div><div id="rewrites">${rewritesHTML(rep)}</div></section>
    </div>`;
}

const quickCache = new Map();
function analyzeQuick(p) {
  const key = p + '|' + state.flavor;
  if (!quickCache.has(key)) quickCache.set(key, analyze(p, '', { flavor: state.flavor }).verdict);
  return quickCache.get(key);
}

function corpusView() {
  const c = state.corpus;
  if (!c) return '<div class="head"><div><h1>Corpus</h1><p class="sub">Loading the corpus.</p></div></div>';
  const s = c.score;
  const rows = c.rows.filter((r) => state.filter === 'all' || (state.filter === 'miss' ? r.miss : r.expect === state.filter));
  const vclass = (v) => ({ exponential: 'v-exp', polynomial: 'v-poly', safe: 'v-safe' })[v] ?? '';
  const lab = (v, d) => (v === 'polynomial' ? `O(n^${d})` : v === 'exponential' ? 'O(2^n)' : v === 'safe' ? 'O(n)' : v);
  return `<div class="head"><div><h1>${s.entries} hand-written patterns, labels checked by the clock</h1>
      <p class="sub">Every label was confirmed by timing a hand-written probe against CPython's re, independent of the analyzer. The analyzer was written alongside this corpus, so read these numbers as a regression check, not a field study.</p></div><span class="tag">model: Python re</span></div>
    <div class="tiles">
      <div class="card tile solid"><span class="lbl">Precision</span><span class="big">${(s.precision * 100).toFixed(1)}%</span><span class="lbl">${s.confusion.tp} of ${s.confusion.tp + s.confusion.fp} flagged are slow</span></div>
      <div class="card tile"><span class="lbl">Recall</span><span class="big">${(s.recall * 100).toFixed(1)}%</span><span class="lbl">${s.confusion.tp} of ${s.confusion.tp + s.confusion.fn} slow ones flagged</span></div>
      <div class="card tile"><span class="lbl">Exact class</span><span class="big">${s.exact}<small style="font-size:15px;opacity:.5">/${s.entries}</small></span><span class="lbl">verdict and degree both right</span></div>
      <div class="card tile"><span class="lbl">JS port vs Python</span><span class="big">${c.agree}<small style="font-size:15px;opacity:.5">/${s.entries}</small></span><span class="lbl">same verdict, computed in this tab</span></div>
    </div>
    <section class="card pad solid-read">
      <div class="row between" style="margin-bottom:10px"><h2>Patterns</h2><div class="seg" role="group" aria-label="Filter">${[['all', 'All'], ['miss', 'Wrong'], ['exponential', 'Exponential'], ['polynomial', 'Polynomial'], ['safe', 'Safe']].map(([k, l]) => `<button type="button" data-filter="${k}" aria-pressed="${state.filter === k}">${l}</button>`).join('')}</div></div>
      <div class="scroll"><table><thead><tr><th>id</th><th>pattern</th><th>label</th><th>analyzer</th><th>note</th></tr></thead><tbody>
      ${rows.map((r) => `<tr class="${r.miss ? 'miss' : ''}" data-load="${esc(r.id)}" tabindex="0"><td class="num">${esc(r.id)}</td><td class="pat">/${esc(r.pattern)}/${esc(r.flags)}</td><td class="${vclass(r.expect)}">${lab(r.expect, r.degree)}</td><td class="${vclass(r.verdict)}">${lab(r.verdict, r.got_degree)}${r.proven ? '' : ' *'}</td><td>${esc(r.note)}</td></tr>`).join('')}
      </tbody></table></div>
      <p class="label" style="margin:10px 0 0">* unproven: the pattern uses lookaround or backreferences, which the model only approximates. Click a row to load it into the playground.</p>
    </section>`;
}

function howView() {
  return `<div class="head"><div><h1>How regex-race works</h1><p class="sub">A backtracking engine is fast when there is one way to read the input and slow when a loop can read the same text many ways and the match then fails. regex-race finds those loops on a graph, proves an input exists, and then times it.</p></div></div>
    <div class="steps">
      <div class="card"><b>Parse</b>A hand-written parser for the shared Python, JavaScript and PCRE subset keeps a source span on every node.</div>
      <div class="card"><b>Build an NFA</b>Thompson construction, then an epsilon-free graph that keeps one edge per distinct epsilon path, so <code>(a*)*</code> shows up as two parallel edges.</div>
      <div class="card"><b>Exponential check</b>Inside a loop, two different paths that read the same string: a parallel edge, or an off-diagonal pair in the product automaton.</div>
      <div class="card"><b>Polynomial check</b>Two loops p and q with one string w that loops at p, moves p to q and loops at q: a path in the triple product. A chain of k links costs about n^(k+1).</div>
      <div class="card"><b>Attack and proof</b>prefix + pump \u00d7 n + suffix, checked with a linear-time simulator to fail at every start offset for several n.</div>
      <div class="card"><b>Race</b>The attack runs in a Web Worker here, or a child process in the CLI, and is killed at the cap. The growth is fitted from the times.</div>
      <div class="card"><b>Rewrite</b>Known fixes are tried, re-analyzed, and kept only if they give the same match or no match on 240 seeded samples plus the attack. The explanation says when the matched text or a capture group can differ.</div>
    </div>
    <div class="two">
      <section class="card pad solid-read"><h2 style="margin-bottom:10px">Command line</h2><pre>pip install git+https://github.com/chasebuilds/regex-race
regex-race check '^(\\w+\\s?)*$' --confirm
regex-race scan src/ --format sarif --output redos.sarif
regex-race corpus</pre></section>
      <section class="card pad solid-read"><h2 style="margin-bottom:10px">What it cannot prove</h2><ul class="notes" style="font-size:13px">
        <li>Lookaround and backreferences are approximated; verdicts on them say "not proven".</li>
        <li>Counted repeats above 32 are treated as unbounded, so <code>\\d{1,100}x</code> is a false positive.</li>
        <li>Engines differ: CPython folds <code>(\\w|\\d)</code> into one class, V8 does not. Pick the model above the race.</li>
        <li>The JavaScript race measures this browser's engine; the CLI measures CPython.</li></ul></section>
    </div>`;
}

const VIEWS = { play: playView, corpus: corpusView, how: howView };

function show(name, keepHash) {
  state.view = VIEWS[name] ? name : 'play';
  stage.innerHTML = `<div class="view">${VIEWS[state.view]()}</div>`;
  document.querySelectorAll('.dock button').forEach((b) => (b.dataset.view === state.view ? b.setAttribute('aria-current', 'page') : b.removeAttribute('aria-current')));
  if (!keepHash) {
    try {
      history.replaceState(null, '', '#' + state.view);
    } catch { /* sandboxed */ }
  }
  if (state.view === 'play') {
    drawChart();
    drawScore();
    drawWeave();
  }
  if (state.view === 'corpus' && !state.corpus) loadCorpus();
}

function refreshPlay() {
  const rep = state.rep;
  $('#show').innerHTML = shown(rep);
  $('#show').className = 'show' + (rep.verdict === 'polynomial' ? ' poly' : '');
  $('#verdict').innerHTML = verdictCard(rep);
  $('#tree').innerHTML = treeHTML(rep);
  $('#rewrites').innerHTML = rewritesHTML(rep);
  document.querySelectorAll('.ex').forEach((b) => b.classList.toggle('on', EXAMPLES[+b.dataset.ex].p === state.pattern));
  $('#mid').textContent = rep.verdict === 'error' ? 'That pattern does not parse yet' : `/${state.pattern}/ is ${rep.verdict === 'safe' ? 'linear' : rep.complexity} on a failing input`;
  drawWeave();
}

// the same attack the race sends, short enough to watch
function drawWeave() {
  const rep = state.rep;
  const ok = rep && rep.verdict !== 'error';
  $('#weave').hidden = !ok;
  setWeave(ok ? { pattern: rep.pattern, flags: flagStr(), attack: plainAttack(laneSpec(rep).attack), fix: rep.rewrites[0]?.pattern ?? null } : null);
}
const plainAttack = (a) => ({ prefix: a.prefix, pumps: a.pumps.map(([p, g]) => [p, g]), suffix: a.suffix });

// ---- race -------------------------------------------------------------------------------

function laneSpec(rep) {
  let attack = rep.attack;
  if (!attack) {
    const probe = firstLoopChar(rep) ?? 'a';
    attack = { prefix: '', pumps: [[probe, '']], suffix: '!' };
  }
  const ks = rep.verdict === 'exponential' ? EXP_KS : POLY_KS;
  return { attack, ks };
}

function firstLoopChar(rep) {
  const n = rep.rx?.nodes.find((x) => x.kind === 'repeat' && x.max === null);
  const c = n?.walk().find((x) => x.kind === 'char');
  return c ? c.cs.pick(0) : null;
}

function stopRace() {
  const r = state.race;
  if (!r) return;
  for (const lane of Object.values(r.lanes)) {
    clearTimeout(lane.timer);
    lane.worker?.terminate();
    lane.worker = null;
  }
  r.running = false;
}

let raceCount = 0;
function startRace() {
  stopRace();
  const rep = state.rep;
  if (!rep || rep.verdict === 'error') return;
  const { attack, ks } = laneSpec(rep);
  const race = { id: ++raceCount, running: true, cap: state.cap, exp: rep.verdict === 'exponential', lanes: {}, start: performance.now() };
  state.race = race;
  const pumps = attack.pumps.map(([p, g]) => [p, g]);
  const run = (key, pattern) => {
    let source;
    try {
      source = toJS(parse(pattern, flagStr()));
      new RegExp(source, 'u');
    } catch {
      return;
    }
    const lane = { key, points: [], killed: null, done: false, worker: null, timer: 0, shown: 0 };
    race.lanes[key] = lane;
    const w = new Worker(new URL('./worker.js', import.meta.url));
    lane.worker = w;
    w.onmessage = (ev) => {
      if (state.race !== race) return;
      const m = ev.data;
      if (m.type === 'start') {
        clearTimeout(lane.timer);
        lane.pending = m;
        lane.timer = setTimeout(() => {
          w.terminate();
          lane.worker = null;
          lane.killed = { k: m.k, n: m.n };
          lane.done = true;
          status(`Killed the ${key === 'orig' ? 'original' : 'rewrite'} at n = ${m.n.toLocaleString()} after ${race.cap} ms.`);
          finishLane(race);
        }, race.cap);
      } else if (m.type === 'point') {
        clearTimeout(lane.timer);
        lane.points.push({ k: m.k, n: m.n, ms: m.ms });
        if (m.ms > race.cap) {
          w.terminate();
          lane.worker = null;
          lane.killed = { k: m.k, n: m.n };
          lane.done = true;
          status(`Stopped the ${key === 'orig' ? 'original' : 'rewrite'} at n = ${m.n.toLocaleString()}: one run took longer than ${race.cap} ms.`);
          finishLane(race);
        }
        kick();
      } else if (m.type === 'done' || m.type === 'error') {
        lane.done = true;
        w.terminate();
        lane.worker = null;
        finishLane(race);
      }
    };
    w.postMessage({ source, flags: 'u', prefix: attack.prefix, pumps, suffix: attack.suffix, ks });
  };
  run('orig', rep.pattern);
  if (rep.rewrites.length) run('fix', rep.rewrites[0].pattern);
  if (!Object.keys(race.lanes).length) {
    race.running = false;
    status('This browser cannot run the pattern, so there is nothing to race.');
    return;
  }
  status(rep.verdict === 'safe' ? 'Racing a probe input: a safe pattern should stay flat.' : 'Racing the attack string at growing sizes...');
  kick();
}

function finishLane(race) {
  kick();
  if (Object.values(race.lanes).every((l) => l.done)) {
    race.running = false;
    const o = race.lanes.orig;
    if (o && !o.killed && state.rep?.verdict !== 'safe') status('Finished without reaching the cap: try a longer cap, or this engine handles the pattern better than the model expects.');
    else if (o && !o.killed) status('Finished: the safe pattern stayed fast at every size.');
  }
}

function status(msg) {
  const el = $('#status');
  if (el) el.textContent = msg;
}

let raf = 0;
function kick() {
  if (!raf) raf = requestAnimationFrame(frame);
}
function frame() {
  raf = 0;
  if (state.view !== 'play') return;
  let again = false;
  const r = state.race;
  if (r) {
    for (const lane of Object.values(r.lanes)) {
      const target = lane.points.length;
      if (lane.shown < target) {
        lane.shown = reduced ? target : Math.min(target, lane.shown + 0.12);
        again = true;
      }
    }
  }
  drawChart();
  drawScore();
  if (again || r?.running) raf = requestAnimationFrame(frame);
}

let W = 640; // narrowed on phones so the tick labels stay readable
let H = 260; // taller on wide screens, where the cards beside it need the height
const PAD = { l: 52, r: 18, t: 16, b: 34 };
const YMIN = 0.001;

function yScale(ms, cap) {
  const top = Math.log10(cap * 2);
  const bot = Math.log10(YMIN);
  const v = Math.log10(Math.max(YMIN, ms));
  return PAD.t + (H - PAD.t - PAD.b) * (1 - (v - bot) / (top - bot));
}

function drawChart() {
  const svg = $('#chart');
  if (!svg) return;
  const w = svg.clientWidth < 520 ? 330 : 640;
  const h = innerWidth > 900 ? 430 : 260;
  if (w !== W || h !== H || !svg.dataset.w) {
    W = w;
    H = h;
    svg.dataset.w = w;
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  }
  const r = state.race;
  const cap = r?.cap ?? state.cap;
  const lanes = r ? Object.values(r.lanes) : [];
  // the x range follows the original; the rewrite is drawn only as far as the original got
  const lead = r?.lanes.orig ?? lanes[0];
  let maxN = 10;
  for (const l of lead ? [lead] : []) {
    for (const p of l.points.slice(0, Math.ceil(l.shown))) maxN = Math.max(maxN, p.n);
    if (l.killed) maxN = Math.max(maxN, l.killed.n);
  }
  const limit = maxN;
  maxN *= 1.06;
  const x = (n) => PAD.l + (W - PAD.l - PAD.r) * (n / maxN);
  const ticks = [0.001, 0.01, 0.1, 1, 10, 100, 1000, 10000].filter((t) => t <= cap * 2);
  const tl = (t) => (t < 0.01 ? '1 \u00b5s' : t < 0.1 ? '10 \u00b5s' : t < 1 ? '0.1 ms' : t < 1000 ? t + ' ms' : t / 1000 + ' s');
  let g = '';
  for (const t of ticks) {
    const y = yScale(t, cap);
    g += `<line class="gridline" x1="${PAD.l}" x2="${W - PAD.r}" y1="${y}" y2="${y}"/><text class="tick" x="${PAD.l - 8}" y="${y + 3.5}" text-anchor="end">${tl(t)}</text>`;
  }
  const xt = niceTicks(maxN);
  for (const t of xt) g += `<text class="tick" x="${x(t)}" y="${H - PAD.b + 16}" text-anchor="middle">${t >= 1000 ? t / 1000 + 'k' : t}</text>`;
  g += `<text class="tick" x="${W - PAD.r}" y="${H - 4}" text-anchor="end">input length (characters)</text>`;
  const yc = yScale(cap, cap);
  g += `<line class="cap" x1="${PAD.l}" x2="${W - PAD.r}" y1="${yc}" y2="${yc}"/><text class="caplabel" x="${PAD.l + 6}" y="${yc - 6}">kill at ${cap < 1000 ? cap + ' ms' : cap / 1000 + ' s'}</text>`;
  const okOrig = state.rep?.verdict === 'safe' ? ' ok' : ''; // a safe original draws in green
  for (const key of ['fix', 'orig']) {
    const l = r?.lanes[key];
    const cls = key + (key === 'orig' ? okOrig : '');
    if (!l || !l.points.length) continue;
    const full = Math.floor(l.shown);
    const keep = key === 'fix' && lead !== l ? (p) => p.n <= limit : () => true;
    const pts = l.points.slice(0, full).filter(keep).map((p) => [x(p.n), yScale(p.ms, cap)]);
    const frac = l.shown - full;
    if (frac > 0 && l.points[full] && keep(l.points[full])) {
      const prev = pts.length ? pts[pts.length - 1] : [x(0), yScale(YMIN, cap)];
      const nx = [x(l.points[full].n), yScale(l.points[full].ms, cap)];
      pts.push([prev[0] + (nx[0] - prev[0]) * frac, prev[1] + (nx[1] - prev[1]) * frac]);
    }
    if (!pts.length) continue;
    const d = pts.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
    const base = H - PAD.b;
    g += `<path class="area ${cls}" d="${d} L${pts[pts.length - 1][0].toFixed(1)} ${base} L${pts[0][0].toFixed(1)} ${base} Z" opacity=".55"/>`;
    g += `<path class="lane ${cls}" d="${d}"/>`;
    pts.forEach((p, i) => {
      const last = i === pts.length - 1;
      g += `<circle class="dot ${cls}${last && r.running ? ' head-dot' : ''}" cx="${p[0].toFixed(1)}" cy="${p[1].toFixed(1)}" r="${last ? 5.5 : 3.2}"/>`;
    });
    if (l.killed && l.shown >= l.points.length) {
      const kx = x(l.killed.n);
      const last = pts[pts.length - 1];
      g += `<path class="lane ${key}" d="M${last[0].toFixed(1)} ${last[1].toFixed(1)} L${kx.toFixed(1)} ${yc.toFixed(1)}" stroke-dasharray="4 4"/>`;
      g += `<g transform="translate(${kx.toFixed(1)} ${yc.toFixed(1)})"><circle r="11" fill="var(--me)" opacity=".18"/><path d="M-5 -5L5 5M5 -5L-5 5" stroke="var(--me)" stroke-width="2.6" stroke-linecap="round"/></g>`;
      g += `<text class="boom" x="${Math.min(kx, W - PAD.r - 4).toFixed(1)}" y="${(yc - 18).toFixed(1)}" text-anchor="end">killed at n=${l.killed.n.toLocaleString()}</text>`;
    }
  }
  if (!r) g += `<text class="tick" x="${W / 2}" y="${H / 2}" text-anchor="middle">Press Race to time the attack</text>`;
  svg.innerHTML = g;
}

function niceTicks(max) {
  const raw = max / 5;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 5, 10].map((m) => m * mag).find((s) => s >= raw) ?? raw;
  const out = [];
  for (let t = 0; t <= max; t += step) out.push(Math.round(t));
  return out;
}

const fmtMs = (ms) => (ms < 0.01 ? (ms * 1000).toFixed(1) + ' \u00b5s' : ms < 10 ? ms.toFixed(2) + ' ms' : ms < 1000 ? ms.toFixed(0) + ' ms' : (ms / 1000).toFixed(2) + ' s');

function drawScore() {
  const el = $('#score');
  if (!el) return;
  const r = state.race;
  const o = r?.lanes.orig;
  const f = r?.lanes.fix;
  const lastO = o?.points[o.points.length - 1];
  const oText = o?.killed ? `&gt; ${fmtMs(r.cap)}<small> killed, n=${o.killed.n.toLocaleString()}</small>` : lastO ? `${fmtMs(lastO.ms)}<small> n=${lastO.n.toLocaleString()}</small>` : '-';
  const atN = o?.killed ? o.killed.n : lastO?.n;
  const fp = f?.points.filter((p) => p.n <= (atN ?? Infinity)).pop() ?? f?.points[f.points.length - 1];
  const fText = fp ? `${fmtMs(fp.ms)}<small> n=${fp.n.toLocaleString()}</small>` : f ? '-' : '<small>no verified rewrite</small>';
  let ratio = '-';
  if (fp && (o?.killed || lastO)) {
    const om = o.killed ? r.cap : lastO.ms;
    const x = om / Math.max(fp.ms, 0.0001);
    ratio = (o.killed ? 'over ' : '') + '\u00d7' + (x >= 100 ? Math.round(x).toLocaleString() : x.toFixed(1));
  }
  el.innerHTML = `<div class="card"><div class="k">original</div><div class="v" style="color:var(${state.rep?.verdict === 'safe' ? '--good' : '--me'})">${oText}</div></div>
    <div class="card"><div class="k">rewrite</div><div class="v" style="color:var(--good)">${fText}</div></div>
    <div class="card"><div class="k">slowdown</div><div class="v">${ratio}</div></div>`;
}

// ---- corpus -----------------------------------------------------------------------------

async function loadCorpus() {
  try {
    const data = await (await fetch('data/corpus.json')).json();
    let agree = 0;
    const rows = data.rows.map((r) => {
      const js = analyze(r.pattern, r.flags, { flavor: 'python' });
      const same = js.verdict === r.verdict && js.degree === (r.verdict === 'exponential' ? null : r.got_degree);
      agree += same;
      const lab = (v, d) => (v === 'polynomial' ? v + d : v);
      return { ...r, miss: lab(r.expect, r.degree) !== lab(r.verdict, r.got_degree), jsSame: same };
    });
    state.corpus = { score: data.score, rows, agree };
    $('#parity').textContent = `JS = Python on ${agree}/${rows.length}`;
    if (state.view === 'corpus') show('corpus', true);
  } catch {
    $('#parity').textContent = 'corpus unavailable offline';
    if (state.view === 'corpus') stage.innerHTML = '<div class="view"><p>The corpus file could not be loaded. Serve docs/ over HTTP to see it.</p></div>';
  }
}

// ---- events -----------------------------------------------------------------------------

let typing = 0;
let raceDelay = 0;
function setPattern(p, race = true) {
  state.pattern = p;
  state.hover = null;
  runAnalysis();
  if (state.view !== 'play') show('play');
  else {
    const input = $('#pat');
    if (input && input.value !== p) input.value = p;
    refreshPlay();
  }
  stopRace();
  state.race = null;
  drawChart();
  drawScore();
  status('');
  clearTimeout(raceDelay);
  if (race) raceDelay = setTimeout(startRace, 450);
}

stage.addEventListener('input', (e) => {
  if (e.target.id !== 'pat') return;
  clearTimeout(typing);
  const v = e.target.value;
  typing = setTimeout(() => setPattern(v, true), 160);
});
stage.addEventListener('keydown', (e) => {
  // a held Enter would restart the race on every auto-repeat
  if (e.key === 'Enter' && e.repeat) { e.preventDefault(); return; }
  if (e.target.id === 'pat' && e.key === 'Enter') {
    clearTimeout(typing);
    setPattern(e.target.value, false);
    startRace();
  }
  if ((e.key === 'Enter' || e.key === ' ') && e.target.dataset?.load) { e.preventDefault(); e.target.click(); }
});
stage.addEventListener('click', (e) => {
  const b = e.target.closest('button, tr[data-load]');
  if (!b) return;
  if (b.dataset.ex !== undefined) {
    setPattern(EXAMPLES[+b.dataset.ex].p);
    toast(`Loaded ${EXAMPLES[+b.dataset.ex].label}`);
  } else if (b.dataset.flag) {
    state.flags[b.dataset.flag] = !state.flags[b.dataset.flag];
    b.setAttribute('aria-pressed', state.flags[b.dataset.flag]);
    setPattern(state.pattern);
    toast(`Flag ${b.dataset.flag} ${state.flags[b.dataset.flag] ? 'on' : 'off'}`);
  } else if (b.dataset.flavor) {
    state.flavor = b.dataset.flavor;
    quickCache.clear();
    show('play');
    setPattern(state.pattern);
    toast(state.flavor === 'python' ? 'Modeling CPython re' : 'Modeling JavaScript engines');
  } else if (b.dataset.cap) {
    state.cap = +b.dataset.cap;
    document.querySelectorAll('[data-cap]').forEach((x) => x.setAttribute('aria-pressed', +x.dataset.cap === state.cap));
    startRace();
    toast(`Time cap ${b.textContent}`);
  } else if (b.id === 'raceBtn') {
    startRace();
    toast('Race started');
  } else if (b.dataset.use !== undefined) {
    const rw = state.rep.rewrites[+b.dataset.use];
    setPattern(rw.pattern);
    toast('Loaded the rewrite');
  } else if (b.dataset.filter) {
    state.filter = b.dataset.filter;
    show('corpus', true);
  } else if (b.dataset.load) {
    const row = state.corpus.rows.find((r) => r.id === b.dataset.load);
    state.flags = { i: row.flags.includes('i'), s: row.flags.includes('s'), m: row.flags.includes('m') };
    state.flavor = 'python';
    show('play');
    setPattern(row.pattern);
    toast(`Loaded ${row.id} with the Python model`);
  }
});
const hoverNode = (e) => {
  const n = e.target.closest?.('.tree .n');
  const next = n ? [+n.dataset.s, +n.dataset.e] : null;
  if (JSON.stringify(next) === JSON.stringify(state.hover)) return;
  state.hover = next;
  const sh = $('#show');
  if (sh && state.rep) sh.innerHTML = shown(state.rep);
};
stage.addEventListener('pointerover', hoverNode);
stage.addEventListener('focusin', hoverNode);
stage.addEventListener('pointerleave', () => {
  state.hover = null;
  const sh = $('#show');
  if (sh && state.rep) sh.innerHTML = shown(state.rep);
});

bindWeave(stage);
document.querySelectorAll('.dock button').forEach((b) => b.addEventListener('click', () => show(b.dataset.view)));
addEventListener('hashchange', () => show(location.hash.slice(1), true));
$('#theme').addEventListener('click', () => {
  const dark = document.documentElement.dataset.theme
    ? document.documentElement.dataset.theme === 'dark'
    : matchMedia('(prefers-color-scheme: dark)').matches;
  const next = dark ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  try {
    localStorage.setItem('rr-theme', next);
  } catch { /* storage blocked */ }
  toast(`${next[0].toUpperCase() + next.slice(1)} theme`);
});

runAnalysis();
show(location.hash.slice(1), true);
setTimeout(loadCorpus, 50);
if (state.view === 'play') raceDelay = setTimeout(startRace, 300);
document.documentElement.dataset.ready = '1';
window.__rr = { state, setPattern, startRace, show, toPlain, compileJS };
