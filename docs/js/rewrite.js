// Safe rewrites and the AST-to-JavaScript printer. Candidates are the same as
// src/regex_race/rewrite.py; verification runs the rewrite in this JS engine (translated
// by toJS so it means exactly what the NFA model means) against the NFA simulator.
import { CharSet, ORDERS, classBody } from './charset.js';
import { parse } from './parser.js';
import { SEVERITY_RANK, analyze } from './analyze.js';

export const SEED = 20260;
export const SAMPLES = 240;

const strip = (n) => {
  while (n.kind === 'group' && n.items.length) n = n.item;
  return n;
};
const items = (n) => {
  n = strip(n);
  return n.kind === 'seq' ? [...n.items] : [n];
};

export function candidates(rx, culprit, loops, kind) {
  const src = rx.chars;
  const sl = (a, b) => src.slice(a, b).join('');
  const text = (n) => sl(n.start, n.end);
  const put = (n, nw) => sl(0, n.start) + nw + sl(n.end, src.length);
  const out = [];
  if (culprit < 0) return out;
  const node = rx.node(culprit);
  if (node.kind === 'repeat' && node.max === null) {
    const inner = strip(node.item);
    if (inner.kind === 'repeat' && inner.max === null) {
      const q = node.min >= 1 && inner.min >= 1 ? '+' : '*';
      const body = text(inner.item) + q;
      const wrapped = sl(node.item.start, inner.start) + body + sl(inner.end, node.item.end);
      const groups = node.item.walk().some((d) => d.kind === 'group' && d.index);
      out.push([put(node, wrapped), 'flatten-nested-quantifier', `\`${text(node)}\` repeats a loop inside a loop; one loop matches the same strings` + (groups ? ', though a capture group inside it can hold a different part of the match' : '')]);
    }
  }
  const alts = node.walk().filter((d) => d.kind === 'alt');
  for (const alt of alts.slice(0, 1)) {
    const branches = alt.items;
    if (branches.every((b) => strip(b).kind === 'char')) {
      let merged = new CharSet();
      for (const b of branches) merged = merged.union(strip(b).cs);
      out.push([put(alt, merged.describe()), 'merge-alternation', 'the branches are single characters, so one character class matches them without a choice']);
    }
    const seen = [];
    for (const b of branches) if (!seen.includes(text(b))) seen.push(text(b));
    if (seen.length < branches.length) {
      out.push([put(alt, seen.join('|')), 'remove-duplicate-branch', 'two branches are identical; keeping one removes the choice']);
    }
    if (branches.length === 2) {
      const a = items(branches[0]);
      const b = items(branches[1]);
      let k = 0;
      while (k < Math.min(a.length, b.length) && text(a[k]) === text(b[k])) k++;
      if (k > 0) {
        const head = sl(a[0].start, a[k - 1].end);
        const ra = k < a.length ? sl(a[k].start, a[a.length - 1].end) : '';
        const rb = k < b.length ? sl(b[k].start, b[b.length - 1].end) : '';
        let nw;
        if (!ra || !rb) {
          const tail = ra || rb;
          // the shorter branch first means the original prefers it: keep that order
          const lazy = ra ? '' : '?';
          nw = tail ? `${head}(?:${tail})?${lazy}` : head;
        } else nw = `${head}(?:${ra}|${rb})`;
        out.push([put(alt, nw), 'factor-common-prefix', 'both branches start the same way; reading the shared part once makes the choice explicit']);
      }
    }
  }
  const targets = loops.length ? loops.map((i) => rx.node(i)) : [node];
  if (!targets.includes(node)) targets.unshift(node);
  for (const t of targets) {
    if (t.kind === 'repeat' && t.mode !== 'possessive') {
      const q = text(t);
      const nw = t.mode === 'lazy' ? q.slice(0, -1) + '+' : q + '+';
      out.push([put(t, nw), 'possessive-quantifier', `\`${nw}\` never gives characters back, so the engine cannot retry other splits (possessive: Python 3.11+, Java, PCRE, Ruby; not JavaScript)`]);
    }
  }
  if (kind === 'search-retry') {
    const first = items(rx.root)[0];
    if (first.kind === 'repeat' && loops.includes(first.id) && first.mode !== 'possessive') {
      const once = first.min === 0 ? '' : text(first.item) + (first.min === 1 ? '' : '{' + first.min + '}');
      out.push([put(first, once), 'drop-leading-loop', 'a search already tries every start offset, so the leading loop adds only rescans; the same strings contain a match, but the match is shorter, so use it only where the code tests for a match, not where it uses the matched text (sub, split, findall, replace)']);
    }
  }
  const uniq = [];
  for (const c of out) if (c[0] !== rx.source && uniq.every((u) => u[0] !== c[0])) uniq.push(c);
  return uniq;
}

// ---- seeded sampling (mulberry32: the Python side uses random.Random) ----------------

export function rng(seed) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    random: next,
    randrange: (n) => Math.floor(next() * n),
    choice: (arr) => arr[Math.floor(next() * arr.length)],
  };
}

export function samples(nfa, extra, seed = SEED, count = SAMPLES) {
  const r = rng(seed);
  let alphabet = [];
  for (const st of nfa.states) {
    for (const e of st.edges) {
      if (e.kind === 'char' && e.tag < 0) {
        for (let o = 0; o < ORDERS.length; o++) {
          const ch = e.cs.pick(o);
          if (!alphabet.includes(ch)) alphabet.push(ch);
        }
      }
    }
  }
  for (const ch of '! \n') if (!alphabet.includes(ch)) alphabet.push(ch);
  alphabet = alphabet.slice(0, 24);
  const out = [...extra];
  for (let i = 0; i < count; i++) {
    let s;
    if (i % 2 === 0) {
      s = walk(nfa, r, alphabet);
      if (r.random() < 0.5 && alphabet.length) s = mutate(s, r, alphabet);
    } else {
      const n = r.randrange(21);
      s = '';
      for (let j = 0; j < n; j++) s += r.choice(alphabet);
    }
    out.push(s);
  }
  return out;
}

function walk(nfa, r, alphabet) {
  let s = nfa.start;
  if (nfa.searchLoop >= 0) s = nfa.states[s].edges[1].target;
  const chars = [];
  for (let step = 0; step < 200; step++) {
    if (s === nfa.final && (r.random() < 0.6 || !nfa.states[s].edges.length)) break;
    const edges = nfa.states[s].edges;
    if (!edges.length) break;
    const e = r.choice(edges);
    if (e.kind === 'char') {
      const fits = alphabet.filter((c) => e.cs.contains(c));
      chars.push(fits.length ? r.choice(fits) : e.cs.pick(0));
      if (chars.length > 30) break;
    }
    s = e.target;
  }
  return chars.join('');
}

function mutate(s, r, alphabet) {
  const a = Array.from(s);
  const op = r.randrange(3);
  let pos = r.randrange(a.length + 1);
  const ch = r.choice(alphabet);
  if (op === 0) return [...a.slice(0, pos), ch, ...a.slice(pos)].join('');
  if (op === 1 && a.length) {
    pos = Math.min(pos, a.length - 1);
    return [...a.slice(0, pos), ...a.slice(pos + 1)].join('');
  }
  if (a.length) {
    pos = Math.min(pos, a.length - 1);
    return [...a.slice(0, pos), ch, ...a.slice(pos + 1)].join('');
  }
  return ch;
}

// ---- AST -> JavaScript source with the same meaning as the NFA model -----------------

function jsEsc(ch, inClass) {
  const cp = ch.codePointAt(0);
  if (/[A-Za-z0-9_]/.test(ch) || (!inClass && ' !"#%&\',-/:;<=>@`~'.includes(ch)) || (inClass && ' !"#$%&\'()*+,./:;<=>?@`{|}~'.includes(ch))) return ch;
  if (cp > 0xffff) return '\\u{' + cp.toString(16) + '}';
  return '\\u' + cp.toString(16).padStart(4, '0');
}

function jsClass(cs) {
  if (cs.empty()) return '[^\\s\\S]';
  return '[' + classBody(cs, jsEsc) + ']';
}

export function toJS(rx) {
  let atom = 0;
  const quant = (n) => {
    let q;
    if (n.min === 0 && n.max === null) q = '*';
    else if (n.min === 1 && n.max === null) q = '+';
    else if (n.min === 0 && n.max === 1) q = '?';
    else if (n.max === null) q = `{${n.min},}`;
    else if (n.min === n.max) q = `{${n.min}}`;
    else q = `{${n.min},${n.max}}`;
    return n.mode === 'lazy' ? q + '?' : q;
  };
  const atomic = (body) => {
    const name = 'rrA' + atom++;
    return `(?=(?<${name}>${body}))\\k<${name}>`;
  };
  const emit = (n) => {
    switch (n.kind) {
      case 'char':
        return jsClass(n.cs);
      case 'seq':
        return n.items.map(emit).join('');
      case 'alt':
        return n.items.map(emit).join('|');
      case 'group':
        return n.index ? `(?<g${n.index}>${emit(n.item)})` : `(?:${emit(n.item)})`;
      case 'atomic':
        return atomic(emit(n.item));
      case 'repeat': {
        const inner = `(?:${emit(n.item)})${quant(n)}`;
        return n.mode === 'possessive' ? atomic(inner) : inner;
      }
      case 'look':
        return `(?${n.behind ? '<' : ''}${n.negate ? '!' : '='}${emit(n.item)})`;
      case 'assert':
        return {
          bol: '^', start: '^', mbol: '(?:^|(?<=\\n))', eol: '(?=\\n?$)', meol: '(?=\\n|$)', end: '$',
          wordb: '\\b', nwordb: '\\B',
        }[n.akind];
      case 'backref':
        return `\\k<g${n.ref}>`;
      default:
        return '(?:)';
    }
  };
  return emit(rx.root);
}

export function compileJS(pattern, flags = '') {
  return new RegExp(toJS(parse(pattern, flags)), 'u');
}

export function suggest(rx, nfa, rep, possessive = true) {
  const attack = rep.attack;
  const extra = attack ? [0, 1, 2, 3, 4, 5, 6].map((k) => attack.build(k)) : [];
  const pool = samples(nfa, extra);
  const out = [];
  for (const [pattern, rule, why] of candidates(rx, rep.culprit, rep.loops, rep.kind)) {
    if (rule === 'possessive-quantifier' && !possessive) continue;
    const after = analyze(pattern, rep.flags, { flavor: rep.flavor });
    if (after.verdict === 'error' || !after.proven) continue;
    if (SEVERITY_RANK[after.severity] >= SEVERITY_RANK[rep.severity]) continue;
    let re;
    try {
      re = compileJS(pattern, rep.flags);
    } catch {
      continue;
    }
    if (pool.every((s) => nfa.matches(s) === re.test(s))) {
      out.push({ pattern, rule, why, complexity: after.complexity, checked: pool.length });
      if (out.length === 2) break;
    }
  }
  return out;
}
