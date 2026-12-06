// Character sets as sorted, disjoint, inclusive code point ranges. A line-for-line port of
// src/regex_race/charset.py; tests/js/parity.test.mjs checks the two agree on the corpus.

export const MAX_CP = 0x10ffff;

const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const UPPER = LOWER.toUpperCase();
const DIGITS = '0123456789';
export const PREFERRED = LOWER + DIGITS + UPPER + " _-.,:;!?@#$%&*+=/\\|~^'\"`()[]{}<>\t\n\r";
export const ORDERS = [
  PREFERRED,
  "!.,;:-_ @#$%&*+=/\\|~^'\"`()[]{}<>?" + DIGITS + LOWER + UPPER + '\t\n\r',
  DIGITS + ' ' + LOWER + UPPER + "_-.,:;!?@#$%&*+=/\\|~^'\"`()[]{}<>\t\n\r",
];

function normalize(ranges) {
  const rs = ranges.map((r) => [r[0], r[1]]).sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const out = [];
  for (const [lo, hi] of rs) {
    const last = out[out.length - 1];
    if (last && lo <= last[1] + 1) {
      if (hi > last[1]) last[1] = hi;
    } else out.push([lo, hi]);
  }
  return out;
}

export class CharSet {
  constructor(ranges = []) {
    this.ranges = normalize(ranges);
  }
  static of(chars) {
    return new CharSet(Array.from(chars).map((c) => [c.codePointAt(0), c.codePointAt(0)]));
  }
  static range(lo, hi) {
    return new CharSet([[lo.codePointAt(0), hi.codePointAt(0)]]);
  }
  static any() {
    return new CharSet([[0, MAX_CP]]);
  }
  equals(o) {
    return o instanceof CharSet && o.ranges.length === this.ranges.length &&
      this.ranges.every((r, i) => r[0] === o.ranges[i][0] && r[1] === o.ranges[i][1]);
  }
  key() {
    return this.ranges.map((r) => r[0] + '-' + r[1]).join(',');
  }
  empty() {
    return this.ranges.length === 0;
  }
  containsCp(cp) {
    for (const [lo, hi] of this.ranges) if (lo <= cp && cp <= hi) return true;
    return false;
  }
  contains(ch) {
    return this.containsCp(ch.codePointAt(0));
  }
  size() {
    return this.ranges.reduce((n, [lo, hi]) => n + hi - lo + 1, 0);
  }
  union(o) {
    return new CharSet(this.ranges.concat(o.ranges));
  }
  intersect(o) {
    const out = [];
    const a = this.ranges;
    const b = o.ranges;
    let i = 0;
    let j = 0;
    while (i < a.length && j < b.length) {
      const lo = Math.max(a[i][0], b[j][0]);
      const hi = Math.min(a[i][1], b[j][1]);
      if (lo <= hi) out.push([lo, hi]);
      if (a[i][1] < b[j][1]) i++;
      else j++;
    }
    return new CharSet(out);
  }
  negate() {
    const out = [];
    let nxt = 0;
    for (const [lo, hi] of this.ranges) {
      if (lo > nxt) out.push([nxt, lo - 1]);
      nxt = hi + 1;
    }
    if (nxt <= MAX_CP) out.push([nxt, MAX_CP]);
    return new CharSet(out);
  }
  overlaps(o) {
    return !this.intersect(o).empty();
  }
  pick(order = 0) {
    for (const ch of ORDERS[order % ORDERS.length]) if (this.contains(ch)) return ch;
    for (const [lo] of this.ranges) if (lo >= 0x20) return String.fromCodePoint(lo);
    return String.fromCodePoint(this.ranges[0][0]);
  }
  casefold() {
    const extra = [];
    for (const [lo, hi] of this.ranges) {
      for (const [a, b, d] of [[65, 90, 32], [97, 122, -32]]) {
        const s = Math.max(lo, a);
        const e = Math.min(hi, b);
        if (s <= e) extra.push([s + d, e + d]);
      }
    }
    return new CharSet(this.ranges.concat(extra));
  }
  describe() {
    for (const [name, cs] of NAMED) if (this.equals(cs)) return name;
    if (this.ranges.length === 1 && this.ranges[0][0] === this.ranges[0][1]) {
      return escapeChar(String.fromCodePoint(this.ranges[0][0]), false);
    }
    const neg = this.negate();
    if (neg.size() < this.size()) return '[^' + classBody(neg) + ']';
    return '[' + classBody(this) + ']';
  }
}

const SPECIAL = new Set('\\^$.|?*+()[]{}');
const CLASS_SPECIAL = new Set('\\]^-[');
const CONTROL = { '\n': '\\n', '\t': '\\t', '\r': '\\r', '\f': '\\f', '\v': '\\v' };

export function escapeChar(ch, inClass) {
  if (CONTROL[ch]) return CONTROL[ch];
  if ((inClass && CLASS_SPECIAL.has(ch)) || (!inClass && SPECIAL.has(ch))) return '\\' + ch;
  const cp = ch.codePointAt(0);
  const hex = (n, w) => n.toString(16).padStart(w, '0');
  if (cp < 0x20 || cp === 0x7f) return '\\x' + hex(cp, 2);
  if (cp > 0xffff) return '\\U' + hex(cp, 8);
  if (cp > 0x7e) return '\\u' + hex(cp, 4);
  return ch;
}

export function classBody(cs, esc = escapeChar) {
  const parts = [];
  for (const [lo, hi] of cs.ranges) {
    const a = esc(String.fromCodePoint(lo), true);
    if (lo === hi) parts.push(a);
    else if (hi === lo + 1) parts.push(a + esc(String.fromCodePoint(hi), true));
    else parts.push(a + '-' + esc(String.fromCodePoint(hi), true));
  }
  return parts.join('');
}

export const DIGIT = CharSet.range('0', '9');
export const WORD = new CharSet([[48, 57], [65, 90], [95, 95], [97, 122]]);
export const SPACE = CharSet.of(' \t\n\r\f\v');
export const NEWLINE = CharSet.of('\n');
export const DOT = NEWLINE.negate();
export const NAMED = [
  ['\\d', DIGIT],
  ['\\D', DIGIT.negate()],
  ['\\w', WORD],
  ['\\W', WORD.negate()],
  ['\\s', SPACE],
  ['\\S', SPACE.negate()],
  ['.', DOT],
  ['[\\s\\S]', CharSet.any()],
];
