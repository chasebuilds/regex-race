// EDA and IDA detection on the epsilon-free NFA. Port of src/regex_race/ambiguity.py.
import { SEARCH_LOOP } from './nfa.js';

export const MAX_PRODUCT_STATES = 160;
export const MAX_TRIPLE_NODES = 60000;

const num = (a, b) => a - b;
const cmpTuple = (a, b) => {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
};

export function tarjan(nodes, adj) {
  const index = new Map();
  const low = new Map();
  const on = new Set();
  const stack = [];
  const comps = [];
  let counter = 0;
  for (const root of nodes) {
    if (index.has(root)) continue;
    const work = [[root, 0]];
    index.set(root, counter);
    low.set(root, counter);
    counter++;
    stack.push(root);
    on.add(root);
    while (work.length) {
      const top = work[work.length - 1];
      const [v, i] = top;
      const succ = adj.get(v) ?? [];
      if (i < succ.length) {
        top[1] = i + 1;
        const w = succ[i];
        if (!index.has(w)) {
          index.set(w, counter);
          low.set(w, counter);
          counter++;
          stack.push(w);
          on.add(w);
          work.push([w, 0]);
        } else if (on.has(w)) low.set(v, Math.min(low.get(v), index.get(w)));
      } else {
        work.pop();
        if (work.length) {
          const u = work[work.length - 1][0];
          low.set(u, Math.min(low.get(u), low.get(v)));
        }
        if (low.get(v) === index.get(v)) {
          const comp = [];
          for (;;) {
            const w = stack.pop();
            on.delete(w);
            comp.push(w);
            if (w === v) break;
          }
          comps.push(comp.sort(num));
        }
      }
    }
  }
  comps.sort((a, b) => a[0] - b[0]);
  return comps;
}

export class Graph {
  constructor(nfa) {
    this.nfa = nfa;
    this.trans = nfa.epsFree();
    this.nodes = nfa.important();
    this.out = new Map(this.nodes.map((n) => [n, []]));
    for (const t of this.trans) this.out.get(t.src).push(t);
    const adj = new Map(this.nodes.map((n) => [n, this.out.get(n).map((t) => t.target)]));
    this.comps = tarjan(this.nodes, adj);
    this.comp = new Map();
    this.comps.forEach((c, i) => c.forEach((s) => this.comp.set(s, i)));
    this.reachCache = new Map();
    this.skipped = []; // searches cut short by a budget
  }
  skip(why) {
    if (!this.skipped.includes(why)) this.skipped.push(why);
  }
  internal(ci) {
    const out = [];
    for (const s of this.comps[ci]) for (const t of this.out.get(s)) if (this.comp.get(t.target) === ci) out.push(t);
    return out;
  }
  nontrivial() {
    const out = [];
    for (let i = 0; i < this.comps.length; i++) if (this.internal(i).length) out.push(i);
    return out;
  }
  atomic(s) {
    return this.nfa.states[s].atomic >= 0;
  }
  reach(src) {
    if (this.reachCache.has(src)) return this.reachCache.get(src);
    const seen = new Set([src]);
    const todo = [src];
    while (todo.length) {
      const s = todo.pop();
      for (const t of this.out.get(s)) {
        if (!seen.has(t.target)) {
          seen.add(t.target);
          todo.push(t.target);
        }
      }
    }
    this.reachCache.set(src, seen);
    return seen;
  }
  path(src, dst, within = null) {
    if (src === dst) return [];
    const prev = new Map();
    const seen = new Set([src]);
    const dq = [src];
    let head = 0;
    while (head < dq.length) {
      const s = dq[head++];
      for (const t of this.out.get(s)) {
        if (seen.has(t.target) || (within && !within.has(t.target))) continue;
        seen.add(t.target);
        prev.set(t.target, t);
        if (t.target === dst) {
          const out = [];
          let cur = dst;
          while (cur !== src) {
            out.push(prev.get(cur));
            cur = prev.get(cur).src;
          }
          return out.reverse();
        }
        dq.push(t.target);
      }
    }
    return null;
  }
}

export function findEda(g) {
  const found = [];
  for (const ci of g.nontrivial()) {
    const w = edaIn(g, ci);
    if (w) found.push(w);
  }
  return found;
}

function edaIn(g, ci) {
  const members = new Set(g.comps[ci]);
  const internal = g.internal(ci);
  for (const t of internal) {
    if (t.mult >= 2 && !g.atomic(t.src)) {
      const back = g.path(t.target, t.src, members);
      if (back === null) continue;
      const cyc = [t, ...back];
      const backs = new Set();
      for (const b of t.backs) for (const x of b) backs.add(x);
      for (const c of back) for (const x of c.backs[0]) backs.add(x);
      const states = new Set();
      for (const c of cyc) {
        states.add(c.src);
        states.add(c.target);
      }
      return { kind: 'exp', p: t.src, q: t.src, path: cyc.map((c) => c.cs), states, backs, via: 'multiplicity' };
    }
  }
  if (members.size > MAX_PRODUCT_STATES) {
    g.skip(`a loop with more than ${MAX_PRODUCT_STATES} states was not checked for exponential ambiguity`);
    return null;
  }
  const out = new Map([...members].map((s) => [s, []]));
  for (const t of internal) out.get(t.src).push(t);
  const key = (n) => n[0] + ',' + n[1];
  const pnodes = [...members].sort(num).map((s) => [s, s]);
  const seen = new Set(pnodes.map(key));
  const padj = new Map();
  for (let i = 0; i < pnodes.length; i++) {
    const [u, v] = pnodes[i];
    const edges = [];
    for (const t1 of out.get(u)) {
      for (const t2 of out.get(v)) {
        const inter = t1.cs.intersect(t2.cs);
        if (inter.empty()) continue;
        const nxt = [t1.target, t2.target];
        edges.push([nxt, inter, t1, t2]);
        if (!seen.has(key(nxt))) {
          seen.add(key(nxt));
          pnodes.push(nxt);
        }
      }
    }
    padj.set(key([u, v]), edges);
  }
  const order = [...pnodes].sort(cmpTuple);
  const ids = new Map(order.map((n, k) => [key(n), k]));
  const adj = new Map(order.map((n) => [ids.get(key(n)), padj.get(key(n)).map((e) => ids.get(key(e[0])))]));
  const comps = tarjan(order.map((_, k) => k), adj);
  for (const comp of comps) {
    const nodes = comp.map((k) => order[k]);
    const diag = nodes.filter((n) => n[0] === n[1] && !g.atomic(n[0]));
    const off = nodes.filter((n) => n[0] !== n[1]);
    if (!diag.length || !off.length) continue;
    const inside = new Set(nodes.map(key));
    const start = diag[0];
    const mid = off[0];
    const there = ppath(padj, start, mid, inside, key);
    const back = ppath(padj, mid, start, inside, key);
    if (!there || !back) continue;
    const cyc = there.concat(back);
    const states = new Set();
    const backs = new Set();
    for (const e of cyc) {
      states.add(e[2].src);
      states.add(e[3].src);
      for (const x of e[2].backs[0]) backs.add(x);
      for (const x of e[3].backs[0]) backs.add(x);
    }
    return { kind: 'exp', p: start[0], q: start[0], path: cyc.map((e) => e[1]), states, backs, via: 'product' };
  }
  return null;
}

function ppath(padj, src, dst, inside, key) {
  const prev = new Map();
  const seen = new Set([key(src)]);
  const dq = [src];
  let head = 0;
  while (head < dq.length) {
    const n = dq[head++];
    for (const e of padj.get(key(n))) {
      const nk = key(e[0]);
      if (!inside.has(nk) || seen.has(nk)) continue;
      seen.add(nk);
      prev.set(nk, [n, e]);
      if (nk === key(dst)) {
        const path = [];
        let cur = dst;
        while (key(cur) !== key(src)) {
          const [p, edge] = prev.get(key(cur));
          path.push(edge);
          cur = p;
        }
        return path.reverse();
      }
      dq.push(e[0]);
    }
  }
  return null;
}

export function findLinks(g) {
  const comps = g.nontrivial();
  const links = new Map();
  for (const c1 of comps) {
    const r = new Set();
    for (const s of g.comps[c1]) for (const x of g.reach(s)) r.add(x);
    for (const c2 of comps) {
      if (c2 === c1 || !g.comps[c2].some((s) => r.has(s))) continue;
      const s2 = new Set(g.comps[c2]);
      const coreach = new Set(g.nodes.filter((s) => [...g.reach(s)].some((x) => s2.has(x))));
      const ws = linksBetween(g, c1, c2, coreach);
      if (ws.length) links.set(c1 + ',' + c2, { pair: [c1, c2], ws });
    }
  }
  return links;
}

function linksBetween(g, c1, c2, coreach) {
  const s1 = new Set(g.comps[c1]);
  const s2 = new Set(g.comps[c2]);
  const in1 = new Map([...s1].map((s) => [s, g.out.get(s).filter((t) => s1.has(t.target))]));
  const in2 = new Map([...s2].map((s) => [s, g.out.get(s).filter((t) => s2.has(t.target))]));
  const out = [];
  for (const p of [...s1].sort(num)) {
    if (g.atomic(p)) continue;
    for (const q of [...s2].sort(num)) {
      const w = triple(g, in1, in2, coreach, p, q);
      if (w) {
        out.push(w);
        if (out.length >= 3) return out;
      }
    }
  }
  return out;
}

function triple(g, in1, in2, coreach, p, q) {
  const key = (n) => n.join(',');
  const start = [p, p, q];
  const goal = key([p, q, q]);
  const prev = new Map();
  const seen = new Set([key(start)]);
  const dq = [start];
  let head = 0;
  while (head < dq.length) {
    const node = dq[head++];
    const [a, b, c] = node;
    for (const t1 of in1.get(a)) {
      for (const t2 of g.out.get(b)) {
        if (!coreach.has(t2.target)) continue;
        const i12 = t1.cs.intersect(t2.cs);
        if (i12.empty()) continue;
        for (const t3 of in2.get(c)) {
          const inter = i12.intersect(t3.cs);
          if (inter.empty()) continue;
          const nxt = [t1.target, t2.target, t3.target];
          const nk = key(nxt);
          if (nk === goal) {
            const path = [inter];
            let cur = node;
            while (key(cur) !== key(start)) {
              const [pn, cs] = prev.get(key(cur));
              path.push(cs);
              cur = pn;
            }
            return { kind: 'link', p, q, path: path.reverse(), states: new Set([p, q]), backs: new Set(), via: 'triple' };
          }
          if (seen.has(nk)) continue;
          seen.add(nk);
          if (seen.size > MAX_TRIPLE_NODES) {
            g.skip(`a search for polynomial ambiguity stopped at ${MAX_TRIPLE_NODES.toLocaleString('en-US')} nodes`);
            return null;
          }
          prev.set(nk, [node, inter]);
          dq.push(nxt);
        }
      }
    }
  }
  return null;
}

export function chains(links, limit = 64) {
  const pairs = [...links.values()].map((l) => l.pair).sort(cmpTuple);
  const succ = new Map();
  for (const [a, b] of pairs) {
    if (!succ.has(a)) succ.set(a, []);
    succ.get(a).push(b);
  }
  const found = [];
  const walk = (c, acc) => {
    if (found.length >= limit * 4) return;
    if (acc.length) found.push(acc.map((x) => [...x]));
    for (const n of succ.get(c) ?? []) {
      acc.push([c, n]);
      walk(n, acc);
      acc.pop();
    }
  };
  for (const start of [...succ.keys()].sort(num)) walk(start, []);
  const cmpChain = (x, y) => {
    if (x.length !== y.length) return y.length - x.length;
    for (let i = 0; i < x.length; i++) {
      const c = cmpTuple(x[i], y[i]);
      if (c) return c;
    }
    return 0;
  };
  found.sort(cmpChain);
  return found.slice(0, limit);
}

export const isSearchLink = (g, w) => {
  const r = g.nfa.states[w.p].repeats;
  return r.length === 1 && r[0] === SEARCH_LOOP;
};
