// Unit checks for the JS charset, parser and seeded sampling.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CharSet, DIGIT, ORDERS, WORD } from '../../docs/js/charset.js';
import { ParseError, flagText, parse, parseFlags } from '../../docs/js/parser.js';
import { NFA } from '../../docs/js/nfa.js';
import { SAMPLES, rng, samples } from '../../docs/js/rewrite.js';
import { analyze } from '../../docs/js/analyze.js';

test('charset algebra', () => {
  const a = new CharSet([[10, 20], [0, 5], [6, 9]]);
  assert.deepEqual(a.ranges, [[0, 20]]);
  assert.equal(a.negate().negate().equals(a), true);
  assert.equal(a.intersect(a.negate()).empty(), true);
  assert.equal(DIGIT.size(), 10);
  assert.equal(WORD.pick(1), '_');
  assert.equal(DIGIT.describe(), '\\d');
  assert.equal(CharSet.of('ab').describe(), '[ab]');
});

test('orders are permutations', () => {
  for (const o of ORDERS) assert.deepEqual([...o].sort(), [...ORDERS[0]].sort());
});

test('parser kinds and spans', () => {
  const rx = parse('^(\\w+\\s?)*$');
  const rep = rx.root.walk().find((n) => n.kind === 'repeat');
  assert.equal(rx.chars.slice(rep.start, rep.end).join(''), '(\\w+\\s?)*');
  assert.equal(rx.groups, 1);
});

test('parser modes and bounds', () => {
  const reps = parse('a*b+?c{2,}d{,4}f?+').root.walk().filter((n) => n.kind === 'repeat');
  assert.deepEqual(reps.map((n) => [n.min, n.max, n.mode]), [
    [0, null, 'greedy'], [1, null, 'lazy'], [2, null, 'greedy'], [0, 4, 'greedy'],
    [0, 1, 'possessive']]);
});

test('ignore case is applied before negation', () => {
  const cs = parse('[^a]', 'i').root.cs;
  assert.equal(cs.contains('A'), false);
  assert.equal(cs.contains('b'), true);
});

test('parse errors', () => {
  for (const p of ['(', 'a)', '[a', 'a{3,1}', '*', 'a**', '[z-a]']) {
    assert.throws(() => parse(p), ParseError, p);
  }
});

test('flags', () => {
  assert.equal(flagText(parseFlags('smi')), 'ims');
  assert.equal(flagText(parseFlags('gu')), '');
  assert.throws(() => parseFlags('q'), ParseError);
});

test('seeded rng is deterministic', () => {
  const a = rng(20260);
  const b = rng(20260);
  for (let i = 0; i < 50; i++) assert.equal(a.random(), b.random());
  const r = rng(1);
  for (let i = 0; i < 200; i++) {
    const x = r.randrange(7);
    assert.ok(Number.isInteger(x) && x >= 0 && x < 7);
  }
});

test('samples are stable and mix matches with failures', () => {
  const nfa = new NFA(parse('^(\\w+\\s?)*$'));
  const s1 = samples(nfa, ['x']);
  assert.deepEqual(s1, samples(nfa, ['x']));
  assert.equal(s1.length, SAMPLES + 1);
  assert.ok(s1.some((s) => nfa.matches(s)) && s1.some((s) => !nfa.matches(s)));
});

test('a budget cut is reported, as in Python, not returned as a proven safe', () => {
  const r = analyze('^(?:a{30}b{30}c{30}d{30}e{30}f{30})*$');
  assert.equal(r.verdict, 'safe');
  assert.equal(r.proven, false);
  assert.deepEqual(r.notes, ['analysis budget reached: a loop with more than 160 states was not checked for exponential ambiguity, so the safe verdict is not proven']);
});
