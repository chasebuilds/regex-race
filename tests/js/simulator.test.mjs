// The NFA simulator decides which attacks count, so it must agree with a real engine. toJS
// prints the parsed pattern as an explicit JavaScript regex (Python's $ becomes (?=\n?$),
// classes become explicit ranges), and V8 is the reference here.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { NFA, codePoints, holds } from '../../docs/js/nfa.js';
import { parse } from '../../docs/js/parser.js';
import { compileJS, samples, toJS } from '../../docs/js/rewrite.js';
import { corpus } from './helpers.mjs';

const MAX_LEN = 12; // some corpus patterns are exponential in V8 too
const lossless = corpus.filter((e) => !/\(\?<?[=!]|\\[1-9]|\(\?P=|\\k</.test(e.pattern));

for (const e of lossless) {
  test(`${e.id} simulator agrees with V8`, () => {
    const rx = parse(e.pattern, e.flags);
    const nfa = new NFA(rx);
    const re = compileJS(e.pattern, e.flags);
    let n = 0;
    for (const s of samples(nfa, ['', 'a', '\n', 'aaab'])) {
      if ([...s].length > MAX_LEN) continue;
      assert.equal(nfa.matches(s), re.test(s), JSON.stringify(s));
      n++;
    }
    assert.ok(n > 20);
  });
}

test('toJS output', () => {
  assert.equal(toJS(parse('a+$')), '(?:[a])+(?=\\n?$)');
  assert.equal(toJS(parse('(?P<y>\\d)(?P=y)')), '(?<g1>[0-9])\\k<g1>');
  assert.equal(toJS(parse('(?>a)')), '(?=(?<rrA0>[a]))\\k<rrA0>');
  assert.equal(toJS(parse('a*+')), '(?=(?<rrA0>(?:[a])*))\\k<rrA0>');
  assert.equal(toJS(parse('a{2,3}?')), '(?:[a]){2,3}?');
});

test('atomic emulation behaves like an atomic group', () => {
  const re = compileJS('^(?>a+)a');
  assert.equal(re.test('aaa'), false); // the atomic loop never gives an a back
  assert.equal(compileJS('^a*+b').test('aaab'), true);
  assert.equal(compileJS('^a*+a').test('aaa'), false);
});

test('python $ allows one trailing newline', () => {
  const re = compileJS('^ab$');
  assert.equal(re.test('ab\n'), true);
  assert.equal(re.test('ab\n\n'), false);
});

test('holds() for each assertion', () => {
  const cps = codePoints('a b\n');
  assert.equal(holds('bol', cps, 0), true);
  assert.equal(holds('bol', cps, 1), false);
  assert.equal(holds('wordb', cps, 1), true);
  assert.equal(holds('nwordb', cps, 2), false);
  assert.equal(holds('eol', cps, 3), true);
  assert.equal(holds('end', cps, 3), false);
  assert.equal(holds('mbol', cps, 4), true);
});

test('code points, not UTF-16 units', () => {
  const nfa = new NFA(parse('^.$'));
  assert.equal(nfa.matches('\u{1F600}'), true);
});
