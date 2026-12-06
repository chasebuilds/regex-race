// Static ReDoS analysis of one pattern. Port of src/regex_race/analyze.py: same verdicts,
// degrees, spans, attack strings and explanations (tests/js/parity.test.mjs checks it).
import { CharSet, ORDERS } from './charset.js';
import { NFA, SEARCH_LOOP, codePoints } from './nfa.js';
import { Graph, chains, findEda, findLinks, isSearchLink } from './ambiguity.js';
import { ParseError, parse } from './parser.js';

export const CHECK_PUMPS = [1, 2, 3, 4, 7];
export const SEVERITY_RANK = { none: 0, low: 1, medium: 2, high: 3 };
const cpLen = (s) => Array.from(s).length;

export class Attack {
  constructor(prefix, pumps, suffix) {
    this.prefix = prefix;
    this.pumps = pumps; // [[pump, glue], ...]
    this.suffix = suffix;
  }
  build(k) {
    return this.prefix + this.pumps.map(([p, g]) => p.repeat(k) + g).join('') + this.suffix;
  }
  toJSON() {
    return { prefix: this.prefix, pumps: this.pumps.map(([pump, glue]) => ({ pump, glue })), suffix: this.suffix };
  }
}

export function severity(r) {
  if (r.verdict === 'exponential') return 'high';
  if (r.verdict === 'polynomial') return (r.degree ?? 0) >= 3 ? 'medium' : 'low';
  return 'none';
}

export function complexity(r) {
  if (r.verdict === 'exponential') return 'O(2^n)';
  if (r.verdict === 'polynomial') return `O(n^${r.degree})`;
  if (r.verdict === 'safe') return 'O(n)';
  return '?';
}

export function analyze(pattern, flags = '', opts = {}) {
  const flavor = opts.flavor ?? 'python';
  const rep = {
    pattern, flags, flavor, verdict: 'safe', degree: 1, kind: '', span: null, explain: '',
    attack: null, proven: true, notes: [], rewrites: [], error: '', culprit: -1, loops: [],
  };
  let rx;
  try {
    rx = parse(pattern, flags);
  } catch (e) {
    if (!(e instanceof ParseError)) throw e;
    rep.verdict = 'error';
    rep.degree = null;
    rep.error = e.message;
    return finish(rep);
  }
  rep.rx = rx;
  const nfa = new NFA(rx, true, flavor);
  rep.nfa = nfa;
  if (nfa.lossy) {
    rep.proven = false;
    const used = [['backreferences', 'backref'], ['lookaround', 'look']].filter(([, k]) => rx.uses(k)).map(([w]) => w);
    rep.notes.push(`uses ${used.join(' and ')}: modeled approximately, verdict not proven`);
  }
  const g = new Graph(nfa);
  rep.graph = g;
  const suffixes = suffixCandidates(g);
  const ambiguous = [];
  for (const w of findEda(g)) {
    const atk = attackFor(g, [[w]], suffixes);
    if (atk) {
      rep.verdict = 'exponential';
      rep.degree = null;
      rep.attack = atk;
      explainEda(rep, rx, g, w);
      break;
    }
    ambiguous.push(loopText(rx, g, w));
  }
  if (rep.verdict === 'safe') {
    const links = findLinks(g);
    for (const chain of chains(links)) {
      const options = chain.map(([a, b]) => links.get(a + ',' + b).ws);
      const atk = attackFor(g, options, suffixes);
      if (!atk) continue;
      rep.verdict = 'polynomial';
      rep.degree = chain.length + 1;
      rep.attack = atk;
      explainIda(rep, rx, g, options.map((o) => o[0]), atk);
      break;
    }
  }
  for (const text of ambiguous) {
    rep.notes.push(`${text} is ambiguous, but every pumped input matched, so it cannot be forced to fail`);
  }
  const cut = [...g.skipped];
  if (nfa.capped) cut.push('the epsilon paths of a state were only partly enumerated');
  if (cut.length) {
    rep.notes.push('analysis budget reached: ' + cut.join('; ') + (rep.verdict === 'safe' ? ', so the safe verdict is not proven' : ''));
    if (rep.verdict === 'safe') rep.proven = false;
  }
  if (rep.verdict === 'safe' && !rep.explain) {
    rep.explain = 'No loop can be pumped into a failing match, so matching time grows linearly with the input.';
  }
  finish(rep);
  if (opts.rewrites && opts.suggest && (rep.verdict === 'exponential' || rep.verdict === 'polynomial') && rep.proven) {
    rep.rewrites = opts.suggest(rx, nfa, rep, opts.possessive ?? true);
  }
  return finish(rep);
}

function finish(rep) {
  rep.severity = severity(rep);
  rep.complexity = complexity(rep);
  return rep;
}

export function toPlain(rep) {
  return {
    pattern: rep.pattern, flags: rep.flags, flavor: rep.flavor, verdict: rep.verdict, degree: rep.degree,
    complexity: rep.complexity, severity: rep.severity, kind: rep.kind, span: rep.span,
    explain: rep.explain, attack: rep.attack ? rep.attack.toJSON() : null, proven: rep.proven,
    notes: rep.notes, rewrites: rep.rewrites, error: rep.error,
  };
}

export function suffixCandidates(g) {
  const classes = [];
  for (const t of g.trans) {
    if (!classes.some((c) => c.equals(t.cs)) && !(t.src === g.nfa.searchLoop && t.target === t.src)) classes.push(t.cs);
  }
  let union = new CharSet();
  for (const cs of classes) union = union.union(cs);
  const outside = union.negate();
  const singles = [];
  if (!outside.empty()) for (let o = 0; o < ORDERS.length; o++) singles.push(outside.pick(o));
  for (let o = 0; o < ORDERS.length; o++) {
    for (const cs of classes) {
      singles.push(cs.pick(o));
      const neg = cs.negate();
      if (!neg.empty()) singles.push(neg.pick(o));
    }
  }
  singles.push('!', ' ', '\n', 'a', '0', '_');
  let uniq = [];
  for (const ch of singles) if (!uniq.includes(ch)) uniq.push(ch);
  uniq = uniq.slice(0, 14);
  const out = ['', ...uniq];
  for (const a of uniq.slice(0, 6)) for (const b of uniq.slice(0, 6)) out.push(a + b);
  return out;
}

export function rejects(nfa, atk, pumps = CHECK_PUMPS) {
  for (const k of pumps) {
    const cps = codePoints(atk.build(k));
    if (nfa.firstStart(cps, cps.length - cpLen(atk.suffix)) !== null) return false;
  }
  return true;
}

const labels = (path, order) => path.map((cs) => cs.pick(order)).join('');

function attackFor(g, options, suffixes) {
  const nfa = g.nfa;
  const tried = new Set();
  let leads = [''];
  if (nfa.searchLoop >= 0) leads = leads.concat(suffixes.filter((s) => cpLen(s) === 1));
  for (const pick of choices(options)) {
    outer: for (const lead of leads) {
      for (let order = 0; order < ORDERS.length; order++) {
        if (lead && pick[0].p !== nfa.searchLoop) continue;
        const pre = g.path(nfa.start, pick[0].p);
        if (pre === null) break outer;
        const prefix = lead + labels(pre.map((t) => t.cs), order);
        const pumps = [];
        let ok = true;
        for (let i = 0; i < pick.length; i++) {
          const w = pick[i];
          let glue = '';
          if (i + 1 < pick.length) {
            const hop = g.path(w.q, pick[i + 1].p);
            if (hop === null) {
              ok = false;
              break;
            }
            glue = labels(hop.map((t) => t.cs), order);
          }
          pumps.push([labels(w.path, order), glue]);
        }
        if (!ok) break outer;
        const key = JSON.stringify([prefix, pumps]);
        if (tried.has(key)) continue;
        tried.add(key);
        for (const suffix of suffixes) {
          const atk = new Attack(prefix, pumps, suffix);
          if (rejects(nfa, atk)) return shorten(nfa, atk);
        }
      }
    }
  }
  return null;
}

function root(s) {
  const a = Array.from(s);
  for (let size = 1; size < a.length; size++) {
    if (a.length % size === 0) {
      const u = a.slice(0, size).join('');
      if (u.repeat(a.length / size) === s) return u;
    }
  }
  return s;
}

function shorten(nfa, atk) {
  for (let i = 0; i < atk.pumps.length; i++) {
    const [pump, glue] = atk.pumps[i];
    const r = root(pump);
    if (r !== pump) {
      const pumps = atk.pumps.map((x) => [...x]);
      pumps[i] = [r, glue];
      const trial = new Attack(atk.prefix, pumps, atk.suffix);
      if (rejects(nfa, trial)) atk = trial;
    }
  }
  return atk;
}

function choices(options) {
  const out = [options.map((o) => o[0])];
  options.forEach((opts, i) => {
    for (const alt of opts.slice(1)) {
      const pick = options.map((o) => o[0]);
      pick[i] = alt;
      out.push(pick);
    }
  });
  return out.slice(0, 8);
}

function commonRepeats(g, states) {
  const lists = [...states].sort((a, b) => a - b).map((s) => g.nfa.states[s].repeats);
  if (!lists.length) return [];
  return lists[0].filter((r) => r !== SEARCH_LOOP && lists.slice(1).every((rs) => rs.includes(r)));
}

function culpritEda(rx, g, w) {
  const common = commonRepeats(g, w.states);
  const used = common.filter((r) => w.backs.has(r));
  if (used.length) return rx.node(used[0]);
  if (common.length) return rx.node(common[common.length - 1]);
  return null;
}

function loopText(rx, g, w) {
  const n = culpritEda(rx, g, w);
  return n ? '`' + rx.text(n) + '`' : 'a loop';
}

export function show(s) {
  return '"' + s.replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/\t/g, '\\t').replace(/\r/g, '\\r').replace(/"/g, '\\"') + '"';
}

function explainEda(rep, rx, g, w) {
  const node = culpritEda(rx, g, w);
  const pump = rep.attack ? rep.attack.pumps[0][0] : '';
  if (!node) {
    rep.kind = 'ambiguous-loop';
    rep.explain = `Two different paths read the same ${show(pump)} and return to the same loop, so each repetition doubles the work on a failing input.`;
    return;
  }
  rep.span = [node.start, node.end];
  rep.culprit = node.id;
  const text = rx.text(node);
  const desc = node.walk().slice(1);
  const inner = desc.filter((d) => d.kind === 'repeat' && d.max === null);
  const alts = desc.filter((d) => d.kind === 'alt');
  if (inner.length) {
    rep.kind = 'nested-quantifier';
    rep.explain = `\`${rx.text(inner[0])}\` repeats inside \`${text}\`, so a run of ${show(pump)} can be split between the inner and outer loop in exponentially many ways, and the engine tries every split before it gives up.`;
  } else if (alts.length) {
    rep.kind = 'overlapping-alternation';
    const branches = alts[0].items.slice(0, 2).map((b) => '`' + rx.text(b) + '`').join(' and ');
    rep.explain = `Inside \`${text}\` the branches ${branches} can match the same ${show(pump)}, so every repetition doubles the paths the engine tries on a failing input.`;
  } else {
    rep.kind = 'ambiguous-loop';
    rep.explain = `\`${text}\` can read ${show(pump)} along two different paths, so every repetition doubles the paths the engine tries on a failing input.`;
  }
}

function sccNode(rx, g, state) {
  const comp = g.comps[g.comp.get(state)];
  const common = commonRepeats(g, new Set(comp));
  if (common.length) return rx.node(common[0]);
  const reps = g.nfa.states[state].repeats.filter((r) => r !== SEARCH_LOOP);
  return reps.length ? rx.node(reps[reps.length - 1]) : null;
}

function explainIda(rep, rx, g, ws, atk) {
  const loops = [];
  const search = isSearchLink(g, ws[0]);
  if (!search) {
    const n = sccNode(rx, g, ws[0].p);
    if (n) loops.push(n);
  }
  for (const w of ws) {
    const n = sccNode(rx, g, w.q);
    if (n && loops.every((m) => m.id !== n.id)) loops.push(n);
  }
  const d = rep.degree;
  const pump = atk.pumps[0][0];
  if (loops.length) {
    rep.span = [Math.min(...loops.map((n) => n.start)), Math.max(...loops.map((n) => n.end))];
    rep.culprit = search ? loops[loops.length - 1].id : loops[0].id;
    rep.loops = loops.map((n) => n.id);
  }
  const names = loops.map((n) => '`' + rx.text(n) + '`').join(', ');
  if (search && loops.length === 1) {
    rep.kind = 'search-retry';
    rep.explain = `An unanchored search retries at each of the n start offsets and ${names} rescans the rest of the run of ${show(pump)} from each one before the match fails: O(n^${d}) steps.`;
  } else if (search) {
    rep.kind = 'search-retry';
    rep.explain = `An unanchored search retries at each start offset, and from each one ${names} can divide the same run of ${show(pump)} in many ways before the match fails: O(n^${d}) steps.`;
  } else {
    rep.kind = 'adjacent-loops';
    rep.explain = `${names} can all match the same run of ${show(pump)}, so the engine tries every way to divide it between them before the match fails: O(n^${d}) steps.`;
  }
}
