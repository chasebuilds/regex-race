import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { attackText, firstSize, walk } from '../../docs/js/walk.js';
import { analyze } from '../../docs/js/analyze.js';
import { toJS } from '../../docs/js/rewrite.js';
import { parse } from '../../docs/js/parser.js';

const corpus = JSON.parse(readFileSync(new URL('../../docs/data/corpus.json', import.meta.url), 'utf8')).rows;
const blocks = (w) => w.cuts.map((c, i) => c - (i ? w.cuts[i - 1] : w.start)).join('+');

test('(a+)+b reads four letters in every possible split', () => {
  const r = walk('^(a+)+b', '', 'aaaa');
  assert.equal(r.matched, false);
  const full = r.ways.filter((w) => w.cuts.at(-1) === 4).map(blocks);
  assert.deepEqual([...full].sort(), ['1+1+1+1', '1+1+2', '1+2+1', '1+3', '2+1+1', '2+2', '3+1', '4']);
  assert.equal(new Set(full).size, 8);
  assert.equal(blocks(r.ways[0]), '4', 'greedy: the first try takes everything');
});

test('one more letter doubles the ways for a nested loop, not for its rewrite', () => {
  const at = (p, n) => walk(p, '', 'a'.repeat(n)).total;
  for (const n of [5, 8, 11]) {
    const ratio = at('^(a+)+b', n + 1) / at('^(a+)+b', n);
    assert.ok(ratio > 1.9 && ratio < 2.1, `n=${n} ratio ${ratio}`);
    assert.equal(at('^a+b', n + 1) - at('^a+b', n), 1);
  }
});

test('overlapping branches cut the text per turn, a one-letter loop stays one block', () => {
  const ways = walk('^(a|aa)+$', '', 'aaa!').ways.map(blocks);
  assert.ok(ways.includes('1+2') && ways.includes('2+1') && ways.includes('1+1+1'));
  assert.equal(blocks(walk('^a+b', '', 'aaa').ways[0]), '3');
});

test('a possessive loop gives nothing back', () => {
  assert.equal(walk('^a++b', '', 'aaaa').total, 1);
  assert.equal(walk('^(?>a+)a', '', 'aaaa').matched, false);
});

test('the walk stops at its budget and says so', () => {
  const r = walk('^(a+)+b', '', 'a'.repeat(40), { keep: 50, budget: 5000 });
  assert.equal(r.over, true);
  assert.equal(r.ways.length, 50);
  assert.ok(r.total > 50);
});

test('attack text matches the race input, first size stays readable', () => {
  const rep = analyze('(a+)+b', '', { flavor: 'generic' });
  assert.equal(attackText({ prefix: 'x', pumps: [['ab', '-']], suffix: '!' }, 2), 'xabab-!');
  const k = firstSize('(a+)+b', '', rep.attack);
  const r = walk('(a+)+b', '', attackText(rep.attack, k));
  assert.ok(k > 1 && r.total <= 160 && !r.matched);
});

test('the walker agrees with the native engine on the corpus', () => {
  let checked = 0;
  for (const row of corpus) {
    let native;
    try {
      native = new RegExp(toJS(parse(row.pattern, row.flags)), 'u');
    } catch {
      continue; // syntax V8 does not have
    }
    const atk = analyze(row.pattern, row.flags, { flavor: 'generic' }).attack;
    const texts = ['', 'a', 'aab', 'ab12', 'a b', 'foo@bar', '1,2,3', '  x  ', 'aa\n', '"q"', 'x=1;y=2', '<a></a>', '127.0.0.1', '-a-b'];
    if (atk) texts.push(attackText(atk, 2), attackText(atk, 3), attackText(atk, 3) + 'b');
    for (const t of texts) {
      const r = walk(row.pattern, row.flags, t);
      if (r.over) continue;
      const m = native.exec(t);
      assert.equal(r.matched, !!m, `${row.id} /${row.pattern}/ on ${JSON.stringify(t)}`);
      if (m) assert.deepEqual([r.start, r.end], [m.index, m.index + m[0].length], `${row.id} span on ${JSON.stringify(t)}`);
      checked++;
    }
  }
  assert.ok(checked > 1500, `only ${checked} checks ran`);
});
