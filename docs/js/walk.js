// A small backtracking matcher that remembers every way it read the text before giving up.
// The analyzer never runs a pattern this way; this exists to draw what an engine does.
import { codePoints, holds } from './nfa.js';
import { parse } from './parser.js';

export const KEEP_WAYS = 4096; // ways stored for drawing
export const STEP_BUDGET = 300000; // character tests before the walk stops counting

const OVER = Symbol('over budget');

// A loop over one character, like a+, reads as one block. Any other loop starts a new block
// on every turn, which is what makes (a|aa)+ cut the same letters in different places.
const single = (n) => {
  let x = n.item;
  while (x.kind === 'group' || x.kind === 'atomic') x = x.item;
  return x.kind === 'char' || (x.kind === 'alt' && x.items.every((c) => c.kind === 'char'));
};

/**
 * Walk a pattern over text. Returns { matched, end, ways, total, steps, over } where each
 * way is { start, cuts }: the offset the attempt began at, then the end of each block.
 */
export function walk(pattern, flags, text, opts = {}) {
  const keep = opts.keep ?? KEEP_WAYS;
  const budget = opts.budget ?? STEP_BUDGET;
  const rx = parse(pattern, flags);
  const cps = codePoints(text);
  const ignoreCase = flags.includes('i');
  const low = (cp) => String.fromCodePoint(cp).toLowerCase();
  const same = (a, b) => a === b || (ignoreCase && low(a) === low(b));
  const ways = [];
  const caps = new Map();
  const trail = []; // one block key per character read
  let total = 0;
  let steps = 0;
  let start = 0;
  let last = '';
  let quiet = 0; // inside lookaround, where reading does not move the match

  const dead = () => {
    if (quiet || !trail.length) return; // nothing read, nothing to draw
    const cuts = [];
    for (let i = 0; i < trail.length; i++) if (i === trail.length - 1 || trail[i + 1] !== trail[i]) cuts.push(start + i + 1);
    const key = `${start}:${cuts}`;
    if (key === last) return; // the same reading, rejected by the next part of the pattern
    last = key;
    total++;
    if (ways.length < keep) ways.push({ start, cuts });
  };
  const tick = () => {
    if (++steps > budget) throw OVER;
  };

  const inside = (n, i, key) => {
    let end = -1;
    run(n, i, key, (j) => {
      end = j;
      return true;
    });
    return end;
  };

  function run(n, i, key, next) {
    switch (n.kind) {
      case 'char': {
        tick();
        if (i >= cps.length || !n.cs.containsCp(cps[i])) {
          dead();
          return false;
        }
        if (quiet) return next(i + 1);
        trail.push(key || String(n.id));
        const ok = next(i + 1);
        if (!ok) trail.pop();
        return ok;
      }
      case 'seq': {
        const go = (k, at) => (k === n.items.length ? next(at) : run(n.items[k], at, key, (j) => go(k + 1, j)));
        return go(0, i);
      }
      case 'alt':
        return n.items.some((item) => run(item, i, key, next));
      case 'group': {
        if (!n.index) return run(n.item, i, key, next);
        return run(n.item, i, key, (j) => {
          const old = caps.get(n.index);
          caps.set(n.index, [i, j]);
          if (next(j)) return true;
          caps.set(n.index, old);
          return false;
        });
      }
      case 'atomic': {
        const depth = trail.length;
        const end = inside(n.item, i, key);
        if (end >= 0 && next(end)) return true;
        trail.length = depth;
        return false;
      }
      case 'repeat': {
        if (n.mode === 'possessive') {
          const depth = trail.length;
          const end = inside(Object.create(n, { mode: { value: 'greedy' } }), i, key);
          if (end >= 0 && next(end)) return true;
          trail.length = depth;
          return false;
        }
        const whole = single(n);
        const turn = (count, at) => {
          const again = () => {
            if (n.max !== null && count >= n.max) return false;
            const k = `${key}/${n.id}${whole ? '' : '.' + count}`;
            return run(n.item, at, k, (j) => (j === at && count >= n.min ? false : turn(count + 1, j)));
          };
          if (count < n.min) return again();
          return n.mode === 'lazy' ? next(at) || again() : again() || next(at);
        };
        return turn(0, i);
      }
      case 'assert':
        if (holds(n.akind, cps, i)) return next(i);
        dead();
        return false;
      case 'look': {
        quiet++;
        let ok = false;
        try {
          if (n.behind) {
            for (let s = i; s >= 0 && !ok; s--) ok = run(n.item, s, key, (j) => j === i);
          } else ok = inside(n.item, i, key) >= 0;
        } finally {
          quiet--;
        }
        if (ok !== n.negate) return next(i);
        dead();
        return false;
      }
      case 'backref': {
        const c = caps.get(n.ref);
        const len = c ? c[1] - c[0] : 0;
        for (let k = 0; k < len; k++) {
          tick();
          if (i + k >= cps.length || !same(cps[c[0] + k], cps[i + k])) {
            dead();
            return false;
          }
        }
        if (!quiet) for (let k = 0; k < len; k++) trail.push(`${key}/b${n.id}`);
        const ok = next(i + len);
        if (!ok && !quiet) trail.length -= len;
        return ok;
      }
      default:
        return next(i);
    }
  }

  const out = { matched: false, end: -1, ways, total: 0, steps: 0, over: false };
  try {
    for (start = 0; start <= cps.length; start++) {
      trail.length = 0;
      caps.clear();
      const end = inside(rx.root, start, '');
      if (end >= 0) {
        out.matched = true;
        out.end = end;
        break;
      }
    }
  } catch (e) {
    if (e !== OVER && !(e instanceof RangeError)) throw e;
    out.over = true;
  }
  return { ...out, start, total, steps };
}

/** The attack text at k pumps, the same string the race sends. */
export function attackText(attack, k) {
  return attack.prefix + attack.pumps.map(([p, gap]) => p.repeat(k) + gap).join('') + attack.suffix;
}

/** The largest k whose walk still fits on screen, so the first picture is readable. */
export function firstSize(pattern, flags, attack, { ways = 160, chars = 14 } = {}) {
  let best = 1;
  for (let k = 1; k <= chars; k++) {
    const text = attackText(attack, k);
    if (Array.from(text).length > chars && k > 1) break;
    const w = walk(pattern, flags, text, { keep: 1, budget: 60000 });
    if (k > 1 && (w.over || w.total > ways)) break;
    best = k;
  }
  return best;
}
