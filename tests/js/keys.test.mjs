import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const src = readFileSync(new URL('../../docs/js/app.js', import.meta.url), 'utf8');

test('a held Enter does not restart the race on every auto-repeat', () => {
  const body = src.slice(src.indexOf("stage.addEventListener('keydown'"));
  const guard = body.indexOf("if (e.key === 'Enter' && e.repeat)");
  assert.ok(guard > 0, 'repeat guard present');
  assert.ok(guard < body.indexOf('startRace()'), 'guard runs before the race starts');
});

test('corpus rows load on Space as well as Enter, without scrolling the page', () => {
  assert.match(src, /\(e\.key === 'Enter' \|\| e\.key === ' '\) && e\.target\.dataset\?\.load\) \{ e\.preventDefault\(\); e\.target\.click\(\); \}/);
});
