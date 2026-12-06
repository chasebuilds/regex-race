// Shared loaders for the JS tests: the corpus and the Python reports it must agree with.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');

export const corpus = readFileSync(join(ROOT, 'src/regex_race/data/corpus.jsonl'), 'utf8')
  .split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l));

export const pythonReports = JSON.parse(
  readFileSync(join(ROOT, 'tests/js/fixtures/python_reports.json'), 'utf8'));

// JSON with sorted keys, so key order never counts as a difference.
export function canon(v) {
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  if (v && typeof v === 'object') {
    return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
  }
  return JSON.stringify(v);
}
