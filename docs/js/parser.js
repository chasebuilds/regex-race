// Regex parser for the shared Python re / JavaScript / PCRE subset. Port of
// src/regex_race/parser.py. Offsets count code points, like Python string indices.
import { CharSet, DIGIT, DOT, SPACE, WORD } from './charset.js';

export const MAX_REPEAT = 1000;

export class ParseError extends Error {
  constructor(message, pos) {
    super(`${message} at offset ${pos}`);
    this.msg = message;
    this.pos = pos;
  }
}

export class Node {
  constructor(kind, start, end, id, kw = {}) {
    this.kind = kind;
    this.start = start;
    this.end = end;
    this.id = id;
    this.items = kw.items ?? [];
    this.cs = kw.cs ?? null;
    this.min = kw.min ?? 0;
    this.max = kw.max === undefined ? null : kw.max;
    this.mode = kw.mode ?? 'greedy';
    this.index = kw.index ?? null;
    this.name = kw.name ?? null;
    this.behind = kw.behind ?? false;
    this.negate = kw.negate ?? false;
    this.akind = kw.akind ?? '';
    this.ref = kw.ref ?? 0;
    this.merge = kw.merge ?? true;
  }
  get item() {
    return this.items[0];
  }
  walk() {
    const out = [this];
    for (const c of this.items) out.push(...c.walk());
    return out;
  }
}

export function parseFlags(text) {
  const f = { i: false, s: false, m: false, x: false };
  for (const ch of text) {
    if ('ismx'.includes(ch)) f[ch] = true;
    else if (!'gyuadL'.includes(ch)) throw new ParseError(`unknown flag '${ch}'`, 0);
  }
  return f;
}

export function flagText(f) {
  return [...'imsx'].filter((c) => f[c]).join('');
}

const ESCAPES = { n: '\n', t: '\t', r: '\r', f: '\f', v: '\v', a: '\x07', 0: '\0' };
const CLASS_ESCAPES = {
  d: DIGIT, D: DIGIT.negate(), w: WORD, W: WORD.negate(), s: SPACE, S: SPACE.negate(),
};
const ASSERT_ESCAPES = { b: 'wordb', B: 'nwordb', A: 'start', Z: 'end', z: 'end' };
const isDigit = (c) => c >= '0' && c <= '9';
const isAlnum = (c) => /^[\p{L}\p{N}]$/u.test(c);
const isIdent = (s) => /^[\p{L}_][\p{L}\p{N}_]*$/u.test(s);

class Parser {
  constructor(src, flags) {
    this.src = src;
    this.s = Array.from(src);
    this.pos = 0;
    this.flags = flags;
    this.groups = 0;
    this.names = {};
    this.nodes = [];
    this.icase = [flags.i];
    this.dotall = [flags.s];
    this.open = [];
  }
  node(kind, start, end, kw) {
    const n = new Node(kind, start, end, this.nodes.length, kw);
    this.nodes.push(n);
    return n;
  }
  peek(k = 0) {
    return this.s[this.pos + k] ?? '';
  }
  startsWith(str, at) {
    const cs = Array.from(str);
    for (let i = 0; i < cs.length; i++) if (this.s[at + i] !== cs[i]) return false;
    return true;
  }
  eat(str) {
    if (this.startsWith(str, this.pos)) {
      this.pos += Array.from(str).length;
      return true;
    }
    return false;
  }
  find(ch, from) {
    for (let i = from; i < this.s.length; i++) if (this.s[i] === ch) return i;
    return -1;
  }
  slice(a, b) {
    return this.s.slice(a, b).join('');
  }
  fail(msg, pos) {
    return new ParseError(msg, pos ?? this.pos);
  }
  skipVerbose() {
    if (!this.flags.x) return;
    while (this.pos < this.s.length) {
      const ch = this.s[this.pos];
      if (' \t\n\r\f\v'.includes(ch)) this.pos++;
      else if (ch === '#') {
        while (this.pos < this.s.length && this.s[this.pos] !== '\n') this.pos++;
      } else break;
    }
  }
  parseLeadingFlags() {
    while (this.startsWith('(?', this.pos)) {
      let j = this.pos + 2;
      while (j < this.s.length && 'aiLmsux'.includes(this.s[j])) j++;
      if (j === this.pos + 2 || j >= this.s.length || this.s[j] !== ')') return;
      for (const ch of this.slice(this.pos + 2, j)) if ('imsx'.includes(ch)) this.flags[ch] = true;
      this.icase = [this.flags.i];
      this.dotall = [this.flags.s];
      this.pos = j + 1;
    }
  }
  parse() {
    this.parseLeadingFlags();
    const root = this.alternation();
    if (this.pos < this.s.length) {
      throw this.fail(this.peek() === ')' ? 'unbalanced parenthesis' : 'unexpected text');
    }
    return root;
  }
  alternation() {
    const start = this.pos;
    const branches = [this.sequence()];
    while (this.peek() === '|') {
      this.pos++;
      branches.push(this.sequence());
    }
    if (branches.length === 1) return branches[0];
    return this.node('alt', start, this.pos, { items: branches });
  }
  sequence() {
    const start = this.pos;
    const items = [];
    for (;;) {
      this.skipVerbose();
      if (this.pos >= this.s.length || '|)'.includes(this.peek())) break;
      const atom = this.atom();
      if (atom === null) continue;
      items.push(this.quantified(atom));
    }
    if (!items.length) return this.node('empty', start, start);
    if (items.length === 1) return items[0];
    return this.node('seq', start, items[items.length - 1].end, { items });
  }
  quantified(atom) {
    for (;;) {
      this.skipVerbose();
      const at = this.pos;
      const ch = this.peek();
      let lo;
      let hi;
      if (ch === '*') [lo, hi] = [0, null];
      else if (ch === '+') [lo, hi] = [1, null];
      else if (ch === '?') [lo, hi] = [0, 1];
      else if (ch === '{') {
        const rng = this.braces();
        if (rng === null) return atom;
        [lo, hi] = rng;
      } else return atom;
      if (ch !== '{') this.pos++;
      if (['assert', 'look', 'empty'].includes(atom.kind) || (atom.kind === 'repeat' && atom.end === at)) {
        throw this.fail(atom.kind !== 'repeat' ? 'nothing to repeat' : 'multiple repeat', at);
      }
      let mode = 'greedy';
      if (this.peek() === '?') {
        mode = 'lazy';
        this.pos++;
      } else if (this.peek() === '+') {
        mode = 'possessive';
        this.pos++;
      }
      atom = this.node('repeat', atom.start, this.pos, { items: [atom], min: lo, max: hi, mode });
    }
  }
  braces() {
    const j = this.find('}', this.pos);
    if (j < 0) return null;
    const body = this.slice(this.pos + 1, j);
    const ci = body.indexOf(',');
    const comma = ci >= 0;
    const loS = comma ? body.slice(0, ci) : body;
    const hiS = comma ? body.slice(ci + 1) : '';
    const digits = (t) => t.length > 0 && /^[0-9]+$/.test(t);
    if (!(digits(loS) || (comma && loS === '')) || !(hiS === '' || digits(hiS))) return null;
    if (!comma && !loS) return null;
    const lo = loS ? parseInt(loS, 10) : 0;
    const hi = comma ? (hiS ? parseInt(hiS, 10) : null) : lo;
    if (hi !== null && hi < lo) throw this.fail('min repeat greater than max repeat', this.pos + 1);
    if (lo > MAX_REPEAT || (hi !== null && hi > MAX_REPEAT)) throw this.fail('repeat count too large', this.pos + 1);
    this.pos = j + 1;
    return [lo, hi];
  }
  charNode(cs, start, merge = true) {
    if (this.icase[this.icase.length - 1]) cs = cs.casefold();
    return this.node('char', start, this.pos, { cs, merge });
  }
  atom() {
    const start = this.pos;
    const ch = this.peek();
    if (ch === '(') return this.group();
    if (ch === '[') {
      const negated = this.peek(1) === '^';
      return this.charNode(this.charClass(), start, !negated);
    }
    if (ch === '.') {
      this.pos++;
      return this.charNode(this.dotall[this.dotall.length - 1] ? CharSet.any() : DOT, start, false);
    }
    if (ch === '^') {
      this.pos++;
      return this.node('assert', start, this.pos, { akind: this.flags.m ? 'mbol' : 'bol' });
    }
    if (ch === '$') {
      this.pos++;
      return this.node('assert', start, this.pos, { akind: this.flags.m ? 'meol' : 'eol' });
    }
    if (ch === '\\') return this.escape();
    if ('*+?'.includes(ch)) throw this.fail('nothing to repeat');
    if (ch === '{' && this.bracesAtAtom()) throw this.fail('nothing to repeat');
    this.pos++;
    return this.charNode(CharSet.of(ch), start);
  }
  bracesAtAtom() {
    const save = this.pos;
    try {
      return this.braces() !== null;
    } finally {
      this.pos = save;
    }
  }
  group() {
    const start = this.pos;
    this.pos++;
    let capture = true;
    let name = null;
    let kind = 'group';
    let behind = false;
    let negate = false;
    let scoped = null;
    if (this.eat('?')) {
      capture = false;
      if (this.eat(':')) {
        /* plain group */
      } else if (this.eat('P<') || (this.peek() === '<' && !'=!'.includes(this.peek(1)) && this.eat('<'))) {
        const end = this.find('>', this.pos);
        if (end < 0) throw this.fail('missing >, unterminated name');
        name = this.slice(this.pos, end);
        if (!isIdent(name)) throw this.fail(`bad character in group name '${name}'`);
        if (name in this.names) throw this.fail(`redefinition of group name '${name}'`);
        this.pos = end + 1;
        capture = true;
      } else if (this.eat('P=')) {
        const end = this.find(')', this.pos);
        if (end < 0) throw this.fail('missing ), unterminated name');
        const ref = this.slice(this.pos, end);
        if (!(ref in this.names)) throw this.fail(`unknown group name '${ref}'`);
        this.pos = end + 1;
        return this.node('backref', start, this.pos, { ref: this.names[ref] });
      } else if (this.eat('#')) {
        const end = this.find(')', this.pos);
        if (end < 0) throw this.fail('missing ), unterminated comment');
        this.pos = end + 1;
        return null;
      } else if (this.eat('=')) kind = 'look';
      else if (this.eat('!')) [kind, negate] = ['look', true];
      else if (this.eat('<=')) [kind, behind] = ['look', true];
      else if (this.eat('<!')) [kind, behind, negate] = ['look', true, true];
      else if (this.eat('>')) kind = 'atomic';
      else {
        let j = this.pos;
        while (j < this.s.length && 'aiLmsux-'.includes(this.s[j])) j++;
        if (j < this.s.length && this.s[j] === ':' && j > this.pos) {
          scoped = this.slice(this.pos, j);
          this.pos = j + 1;
        } else if (j < this.s.length && this.s[j] === ')' && j > this.pos) {
          throw this.fail('global flags not at the start of the expression');
        } else throw this.fail('unknown extension ?' + this.peek());
      }
    }
    let index = null;
    if (capture) {
      this.groups++;
      index = this.groups;
      if (name) this.names[name] = index;
      this.open.push(index);
    }
    if (scoped !== null) {
      const [on, off = ''] = scoped.split('-');
      const top = (a) => a[a.length - 1];
      this.icase.push(on.includes('i') || (top(this.icase) && !off.includes('i')));
      this.dotall.push(on.includes('s') || (top(this.dotall) && !off.includes('s')));
    }
    const body = this.alternation();
    if (scoped !== null) {
      this.icase.pop();
      this.dotall.pop();
    }
    if (!this.eat(')')) throw this.fail('missing ), unterminated subpattern', start);
    if (capture) this.open.pop();
    if (kind === 'look') return this.node('look', start, this.pos, { items: [body], behind, negate });
    if (kind === 'atomic') return this.node('atomic', start, this.pos, { items: [body] });
    return this.node('group', start, this.pos, { items: [body], index, name });
  }
  escape() {
    const start = this.pos;
    this.pos++;
    const ch = this.peek();
    if (!ch) throw this.fail('bad escape (end of pattern)', start);
    if (CLASS_ESCAPES[ch]) {
      this.pos++;
      return this.charNode(CLASS_ESCAPES[ch], start);
    }
    if (ASSERT_ESCAPES[ch]) {
      this.pos++;
      return this.node('assert', start, this.pos, { akind: ASSERT_ESCAPES[ch] });
    }
    if (isDigit(ch) && ch !== '0') {
      let j = this.pos;
      while (j < this.s.length && isDigit(this.s[j]) && j - this.pos < 2) j++;
      const ref = parseInt(this.slice(this.pos, j), 10);
      if (ref > this.groups || this.open.includes(ref)) throw this.fail(`invalid group reference ${ref}`, start + 1);
      this.pos = j;
      return this.node('backref', start, this.pos, { ref });
    }
    if (ch === 'k' && this.peek(1) === '<') {
      const end = this.find('>', this.pos);
      const name = end > 0 ? this.slice(this.pos + 2, end) : '';
      if (!(name in this.names)) throw this.fail(`unknown group name '${name}'`, start);
      this.pos = end + 1;
      return this.node('backref', start, this.pos, { ref: this.names[name] });
    }
    return this.charNode(CharSet.of(this.escapedChar(start)), start);
  }
  escapedChar(start) {
    const ch = this.peek();
    this.pos++;
    if (ch in ESCAPES) return ESCAPES[ch];
    if ('xuU'.includes(ch)) {
      const width = { x: 2, u: 4, U: 8 }[ch];
      const digits = this.slice(this.pos, this.pos + width);
      if (digits.length !== width || !/^[0-9a-fA-F]+$/.test(digits)) {
        throw this.fail(`incomplete escape \\${ch}${digits}`, start);
      }
      this.pos += width;
      const cp = parseInt(digits, 16);
      if (cp > 0x10ffff) throw this.fail('bad escape', start);
      return String.fromCodePoint(cp);
    }
    if (isAlnum(ch)) throw this.fail(`bad escape \\${ch}`, start);
    return ch;
  }
  charClass() {
    const start = this.pos;
    this.pos++;
    const negate = this.eat('^');
    let acc = new CharSet();
    let first = true;
    for (;;) {
      const ch = this.peek();
      if (!ch) throw this.fail('unterminated character set', start);
      if (ch === ']' && !first) {
        this.pos++;
        break;
      }
      first = false;
      const lo = this.classAtom();
      if (lo instanceof CharSet) {
        acc = acc.union(lo);
        continue;
      }
      if (this.peek() === '-' && !['', ']'].includes(this.peek(1))) {
        const save = this.pos;
        this.pos++;
        const hi = this.classAtom();
        if (hi instanceof CharSet) throw this.fail('bad character range', save - 1);
        if (hi.codePointAt(0) < lo.codePointAt(0)) throw this.fail(`bad character range ${lo}-${hi}`, save - 1);
        acc = acc.union(new CharSet([[lo.codePointAt(0), hi.codePointAt(0)]]));
      } else acc = acc.union(CharSet.of(lo));
    }
    if (this.icase[this.icase.length - 1]) acc = acc.casefold(); // case-close before negating
    return negate ? acc.negate() : acc;
  }
  classAtom() {
    const ch = this.peek();
    if (ch !== '\\') {
      this.pos++;
      return ch;
    }
    const start = this.pos;
    this.pos++;
    const esc = this.peek();
    if (CLASS_ESCAPES[esc]) {
      this.pos++;
      return CLASS_ESCAPES[esc];
    }
    if (esc === 'b') {
      this.pos++;
      return '\b';
    }
    return this.escapedChar(start);
  }
}

export function parse(source, flags = '') {
  const f = typeof flags === 'string' ? parseFlags(flags) : { ...flags };
  const p = new Parser(source, f);
  const root = p.parse();
  return {
    source,
    chars: p.s,
    root,
    flags: p.flags,
    groups: p.groups,
    names: p.names,
    nodes: p.nodes,
    uses: (kind) => p.nodes.some((n) => n.kind === kind),
    node: (id) => p.nodes[id],
    text: (n) => p.s.slice(n.start, n.end).join(''),
  };
}
