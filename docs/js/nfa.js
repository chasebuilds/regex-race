// Thompson NFA, set-based simulator and epsilon-free graph. Port of src/regex_race/nfa.py.
import { CharSet, WORD } from './charset.js';

export const REPEAT_CAP = 32;
export const SEARCH_LOOP = -2;
export const DFS_BUDGET = 50000;
const STATIC_PASS = new Set(['bol', 'mbol', 'start', 'wordb', 'nwordb']);

export function anchored(n) {
  const k = n.kind;
  if (k === 'assert') return n.akind === 'bol' || n.akind === 'start';
  if (k === 'alt') return n.items.every(anchored);
  if (k === 'group' || k === 'atomic') return anchored(n.item);
  if (k === 'repeat') return n.min >= 1 && anchored(n.item);
  if (k === 'seq') {
    for (const item of n.items) {
      if (anchored(item)) return true;
      if (!(item.kind === 'look' || (item.kind === 'assert' && (item.akind === 'wordb' || item.akind === 'nwordb')))) return false;
    }
  }
  return false;
}

const isWord = (cps, i) => i >= 0 && i < cps.length && WORD.containsCp(cps[i]);
const NL = 10;

export function holds(akind, cps, pos) {
  const n = cps.length;
  switch (akind) {
    case 'bol':
    case 'start':
      return pos === 0;
    case 'mbol':
      return pos === 0 || cps[pos - 1] === NL;
    case 'eol':
      return pos === n || (pos === n - 1 && cps[pos] === NL);
    case 'meol':
      return pos === n || cps[pos] === NL;
    case 'end':
      return pos === n;
    case 'wordb':
      return isWord(cps, pos - 1) !== isWord(cps, pos);
    case 'nwordb':
      return isWord(cps, pos - 1) === isWord(cps, pos);
    default:
      return true;
  }
}

export const codePoints = (text) => Array.from(text, (c) => c.codePointAt(0));

export class NFA {
  constructor(rx, search = true, flavor = 'python') {
    this.rx = rx;
    this.merge = flavor === 'python';
    this.states = [];
    this.repeatStack = [];
    this.atomicStack = [];
    this.lossy = false;
    this.capped = false; // the epsilon-path search hit DFS_BUDGET
    this.anchored = anchored(rx.root);
    this.searchLoop = -1;
    if (search && !this.anchored) {
      const loop = this.newState();
      this.states[loop].repeats = [SEARCH_LOOP];
      this.searchLoop = loop;
      const [bs, be] = this.build(rx.root);
      this.add(loop, { kind: 'char', target: loop, cs: CharSet.any(), akind: '', tag: SEARCH_LOOP });
      this.add(loop, { kind: 'eps', target: bs, cs: null, akind: '', tag: -1 });
      this.start = loop;
      this.final = be;
      this.body = bs;
    } else {
      [this.start, this.final] = this.build(rx.root);
      this.body = this.start;
    }
  }
  newState() {
    const atomic = this.atomicStack.length ? this.atomicStack[this.atomicStack.length - 1] : -1;
    this.states.push({ edges: [], repeats: [...this.repeatStack], atomic });
    return this.states.length - 1;
  }
  add(s, e) {
    this.states[s].edges.push(e);
  }
  eps(a, b, tag = -1) {
    this.add(a, { kind: 'eps', target: b, cs: null, akind: '', tag });
  }
  build(n) {
    const k = n.kind;
    if (k === 'char') {
      const s = this.newState();
      const e = this.newState();
      this.add(s, { kind: 'char', target: e, cs: n.cs, akind: '', tag: -1 });
      return [s, e];
    }
    if (k === 'seq') {
      let [s, e] = this.build(n.items[0]);
      for (const item of n.items.slice(1)) {
        const [s2, e2] = this.build(item);
        this.eps(e, s2);
        e = e2;
      }
      return [s, e];
    }
    if (k === 'alt' && this.merge && n.items.every((c) => c.kind === 'char' && c.merge) &&
        new Set(n.items.map((c) => this.rx.text(c))).size > 1) {
      let merged = new CharSet();
      for (const c of n.items) merged = merged.union(c.cs);
      const s = this.newState();
      const e = this.newState();
      this.add(s, { kind: 'char', target: e, cs: merged, akind: '', tag: -1 });
      return [s, e];
    }
    if (k === 'alt') {
      const s = this.newState();
      const e = this.newState();
      for (const item of n.items) {
        const [bs, be] = this.build(item);
        this.eps(s, bs);
        this.eps(be, e);
      }
      return [s, e];
    }
    if (k === 'group') return this.build(n.item);
    if (k === 'atomic') {
      this.atomicStack.push(n.id);
      try {
        return this.build(n.item);
      } finally {
        this.atomicStack.pop();
      }
    }
    if (k === 'repeat') {
      if (n.mode === 'possessive') this.atomicStack.push(n.id);
      this.repeatStack.push(n.id);
      try {
        return this.buildRepeat(n);
      } finally {
        this.repeatStack.pop();
        if (n.mode === 'possessive') this.atomicStack.pop();
      }
    }
    if (k === 'assert') {
      const s = this.newState();
      const e = this.newState();
      this.add(s, { kind: 'assert', target: e, cs: null, akind: n.akind, tag: -1 });
      return [s, e];
    }
    if (k === 'look') {
      this.lossy = true;
      const s = this.newState();
      return [s, s];
    }
    if (k === 'backref') {
      this.lossy = true;
      const group = this.rx.nodes.find((g) => g.kind === 'group' && g.index === n.ref);
      if (!group) {
        const s = this.newState();
        return [s, s];
      }
      return this.build(group.item);
    }
    const s = this.newState();
    return [s, s];
  }
  buildRepeat(n) {
    const lo = Math.min(n.min, REPEAT_CAP);
    let hi = n.max;
    if (hi !== null && hi > REPEAT_CAP) hi = null;
    const s = this.newState();
    let e = s;
    for (let i = 0; i < lo; i++) {
      const [bs, be] = this.build(n.item);
      this.eps(e, bs);
      e = be;
    }
    if (hi === null) {
      const loop = this.newState();
      this.eps(e, loop);
      const [bs, be] = this.build(n.item);
      this.eps(loop, bs);
      this.eps(be, loop, n.id);
      const out = this.newState();
      this.eps(loop, out);
      return [s, out];
    }
    const out = this.newState();
    let tail = e;
    for (let i = 0; i < hi - lo; i++) {
      const [bs, be] = this.build(n.item);
      this.eps(tail, bs);
      this.eps(tail, out);
      tail = be;
    }
    this.eps(tail, out);
    return [s, out];
  }

  closure(seeds, cps, pos) {
    const seen = new Set(seeds);
    const stack = [...seeds];
    while (stack.length) {
      const s = stack.pop();
      for (const e of this.states[s].edges) {
        if (e.kind === 'char' || seen.has(e.target)) continue;
        if (e.kind === 'assert' && !holds(e.akind, cps, pos)) continue;
        seen.add(e.target);
        stack.push(e.target);
      }
    }
    return seen;
  }
  step(cur, cp) {
    const nxt = [];
    for (const s of [...cur].sort((a, b) => a - b)) {
      for (const e of this.states[s].edges) if (e.kind === 'char' && e.cs.containsCp(cp)) nxt.push(e.target);
    }
    return nxt;
  }
  matches(text) {
    const cps = typeof text === 'string' ? codePoints(text) : text;
    let cur = this.closure([this.start], cps, 0);
    if (cur.has(this.final)) return true;
    for (let pos = 0; pos < cps.length; pos++) {
      const nxt = this.step(cur, cps[pos]);
      if (!nxt.length) return false;
      cur = this.closure(nxt, cps, pos + 1);
      if (cur.has(this.final)) return true;
    }
    return false;
  }
  matchFrom(cps, i) {
    let cur = this.closure([this.body], cps, i);
    if (cur.has(this.final)) return true;
    for (let pos = i; pos < cps.length; pos++) {
      const nxt = this.step(cur, cps[pos]);
      if (!nxt.length) return false;
      cur = this.closure(nxt, cps, pos + 1);
      if (cur.has(this.final)) return true;
    }
    return false;
  }
  firstStart(text, before) {
    const cps = typeof text === 'string' ? codePoints(text) : text;
    const last = this.searchLoop < 0 ? 0 : before - 1;
    for (let i = 0; i <= Math.min(last, cps.length); i++) {
      if (i < before && this.matchFrom(cps, i)) return i;
    }
    return null;
  }

  important() {
    const t = new Set([this.start]);
    for (const st of this.states) for (const e of st.edges) if (e.kind === 'char') t.add(e.target);
    return [...t].sort((a, b) => a - b);
  }
  epsFree() {
    const out = [];
    for (const p of this.important()) {
      const found = new Map();
      const budget = { n: DFS_BUDGET };
      this.paths(p, [], found, budget);
      if (budget.n < 0) this.capped = true;
      const keys = [...found.keys()].sort((a, b) => a[0] - b[0] || a[1] - b[1]);
      for (const key of keys) {
        const backs = found.get(key);
        const e = this.states[key[0]].edges[key[1]];
        out.push({ src: p, cs: e.cs, target: e.target, mult: backs.length, backs });
      }
    }
    return out;
  }
  paths(s, tags, found, budget, keyCache = new Map()) {
    budget.n--;
    if (budget.n < 0) return;
    const edges = this.states[s].edges;
    for (let i = 0; i < edges.length; i++) {
      const e = edges[i];
      if (e.kind === 'char') {
        const id = s * 4096 + i;
        let key = keyCache.get(id);
        if (!key) {
          key = [s, i];
          keyCache.set(id, key);
        }
        if (!found.has(key)) found.set(key, []);
        const got = found.get(key);
        if (got.length < 2) got.push(new Set(tags));
        continue;
      }
      if (e.kind === 'assert' && !STATIC_PASS.has(e.akind)) continue;
      if (e.tag >= 0) {
        if (tags.includes(e.tag)) continue;
        tags.push(e.tag);
      }
      this.paths(e.target, tags, found, budget, keyCache);
      if (e.tag >= 0) tags.pop();
    }
  }
}
