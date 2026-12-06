// The browser analyzer is a port of the Python one: on every corpus pattern, in both
// engine flavors, the full report (verdict, degree, span, explanation, attack, notes and
// verified rewrites) must be identical to the one Python wrote to the fixture.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyze, toPlain } from '../../docs/js/analyze.js';
import { suggest } from '../../docs/js/rewrite.js';
import { canon, corpus, pythonReports } from './helpers.mjs';

test('the fixture covers the whole corpus', () => {
  assert.equal(corpus.length, 129);
  assert.deepEqual(Object.keys(pythonReports).sort(), corpus.map((e) => e.id).sort());
});

for (const e of corpus) {
  test(`${e.id} /${e.pattern}/ matches Python in both flavors`, () => {
    for (const flavor of ['python', 'generic']) {
      const js = toPlain(analyze(e.pattern, e.flags, { flavor, rewrites: true, suggest }));
      assert.equal(canon(js), canon(pythonReports[e.id][flavor]), flavor);
    }
  });
}

test('parse errors carry the same message', () => {
  for (const p of ['(', 'a{3,1}', '[b-a]', '*a', 'a**', '(?P=x)']) {
    const js = analyze(p);
    assert.equal(js.verdict, 'error');
    assert.match(js.error, /at offset \d+$/);
  }
  assert.equal(analyze('(').error, 'missing ), unterminated subpattern at offset 0');
  assert.equal(analyze('a{3,1}').error, 'min repeat greater than max repeat at offset 2');
});
