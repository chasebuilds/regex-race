# regex-race

[![CI](https://github.com/chasebuilds/regex-race/actions/workflows/ci.yml/badge.svg)](https://github.com/chasebuilds/regex-race/actions/workflows/ci.yml)
[![Playground](https://img.shields.io/badge/playground-live-c4553a)](https://chasebuilds.github.io/regex-race/)

**Find regular expressions that can hang a server, prove it with an input, and suggest a fix
that matches the same strings.** regex-race reads a pattern the way a backtracking engine
runs it, finds loops that can read the same text more than one way, builds an attack string
that makes the match fail slowly, times it in a child process that is killed at a cap, and
checks every rewrite it suggests against the original before showing it.

Python 3.11+, zero runtime dependencies. The same analyzer runs in the browser:
**[open the playground](https://chasebuilds.github.io/regex-race/)**.

![The playground: an exponential pattern races to the kill line while its verified rewrite stays flat](docs/media/hero.gif)

## What it finds

Catastrophic backtracking (ReDoS): a pattern such as `^(\w+\s?)*$` takes about 2^n steps to
reject a string of n characters, because a backtracking engine tries every way to split the
text between the inner and outer loop. Nested loops give exponential time; two loops that can
trade the same characters, or one loop that an unanchored search retries at every offset,
give polynomial time (n^2, n^3, ...).

On the bundled corpus of **129 hand-written patterns** (45 exponential, 33 polynomial,
51 safe), each label confirmed by timing a hand-written probe against CPython's `re`:

| | |
|---|---|
| precision | **96.2%** (76 of 79 flagged patterns are slow) |
| recall | **97.4%** (76 of 78 slow patterns are flagged) |
| verdict and degree both right | **124 of 129** |
| slow patterns with a verified rewrite | **59 of 78** |
| JavaScript port agreeing with Python | **129 of 129**, every field, both engine models |

The five it gets wrong, all listed in `regex-race corpus` and pinned by a test:

- `^(?=(a+)+$)` and `^(?!(\w+\s?)*$)`: false negatives. The slow loop sits inside a
  lookahead, and lookaround is approximated, so these come out safe and "not proven".
- `(?<=\d)\s+$` and `(?<!\s)\s+$`: false positives. The lookbehind would stop the retry at
  most offsets; the model treats it as always true.
- `\d{1,100}x`: false positive. Counted repeats above 32 are modeled as unbounded loops.

The analyzer and this corpus were written together, so read these numbers as a regression
check that keeps the analyzer honest, not as a measurement on code in the wild.
**All data in this repo is synthetic.**

## Quickstart

```sh
pip install git+https://github.com/chasebuilds/regex-race
regex-race check '^(\w+\s?)*$' --confirm
```

```text
regex-race 0.1.0: /^(\w+\s?)*$/
  verdict   EXPONENTIAL O(2^n), severity high
  where     ^(\w+\s?)*$
             ^^^^^^^^^
  why       `\w+` repeats inside `(\w+\s?)*`, so a run of "a" can be split between the inner
            and outer loop in exponentially many ways, and the engine tries every split
            before it gives up.
  attack    "a" + "a" * n + "-"
  measured  n=6: 0.0 ms, n=10: 0.0 ms, n=14: 0.4 ms, n=16: 1.5 ms, n=18: 5.1 ms, n=20: 20.5
            ms, n=22: 81.4 ms, n=24: 321.8 ms, n=26: killed. exponential, x1.99 per extra
            pump, then killed at the cap
  rewrite   ^(\w+\s?)*+$   O(n), `(\w+\s?)*+` never gives characters back, so the engine
            cannot retry other splits (possessive: Python 3.11+, Java, PCRE, Ruby; not
            JavaScript); same match or no match as the original on 247 strings
```

Exit codes: `check` returns 0 for safe, 1 for vulnerable, 2 when the pattern does not parse.

Scan a source tree (`.py`, `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.tsx`, `.go`, `.java`,
`.rb`):

```sh
regex-race scan src/ --fail-on high
regex-race scan . --format sarif --output regex-race.sarif
regex-race scan . --format json --exclude 'vendor/*' --show-safe
regex-race corpus
```

| command | options |
|---|---|
| `regex-race check PATTERN` | `--flags` (any of `imsx`), `--flavor python\|generic`, `--mode search\|match\|fullmatch`, `--confirm`, `--cap SECONDS`, `--format text\|json`, `--no-rewrite` |
| `regex-race scan PATH...` | `--format text\|json\|sarif`, `--output FILE`, `--fail-on never\|low\|medium\|high`, `--exclude GLOB`, `--confirm`, `--cap SECONDS`, `--show-safe`, `--flavor auto\|python\|generic` |
| `regex-race corpus` | `--format text\|json`, `--file CORPUS.jsonl` |

`scan` reads Python `re` calls (`compile`, `search`, `match`, `fullmatch`, `findall`,
`finditer`, `split`, `sub`, `subn`, and the same in the `regex` module) with their flag arguments, JavaScript and TypeScript regex
literals and `new RegExp("...")`, Ruby `/.../`, `%r{...}` and `Regexp.new`, Java
`Pattern.compile` and `String.matches/replaceAll/replaceFirst/split`, and Go `regexp`
calls. Python's `re.match` and `re.fullmatch` are analyzed as a single attempt at offset 0,
not as a search, and `--confirm` times them the same way. For calls that use the matched
text (`sub`, `subn`, `split`, `findall`, `finditer`), rewrites that change the match span
are not offered. Go's `regexp` is RE2, which runs in linear time, so Go findings are
reported but never fail the build. JavaScript and TypeScript findings are never offered a
possessive rewrite, since V8 has no possessive quantifiers.

## GitHub Actions and code scanning

```yaml
name: redos
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  regex-race:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: actions/setup-python@v6
        with:
          python-version: "3.13"
      - run: pip install git+https://github.com/chasebuilds/regex-race
      - run: regex-race scan . --format sarif --output regex-race.sarif --fail-on high
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: regex-race.sarif
```

The SARIF file (2.1.0) has two rules, `redos-exponential` (security-severity 7.5) and
`redos-polynomial` (5.3). Each result carries the culprit's explanation, the attack string
and the best verified rewrite; levels are `error` for high, `warning` for medium and `note`
for low. This repo's own CI runs the same scan on itself.

## How it works

1. **Parse.** A hand-written parser for the shared subset of Python, JavaScript, Java and
   PCRE syntax: groups (named, non-capturing, atomic), lazy and possessive quantifiers,
   counted repeats, classes, scoped and verbose flags, lookaround and backreferences. Every
   node keeps its source span, which is what the caret and the underline point at.
2. **Build an NFA.** Thompson construction, with an implicit any-character loop in front
   when the pattern is unanchored (that is how `re.search` behaves). The graph is then made
   epsilon-free, keeping one edge per distinct epsilon path, so `(a*)*` shows up as two
   parallel edges for the same character.
3. **Exponential check (EDA).** Inside one strongly connected component, look for two
   different paths from a state back to itself that read the same string: either a parallel
   edge, or a product-automaton cycle that passes through a diagonal pair `(p, p)` and an
   off-diagonal pair. States inside an atomic group or possessive loop cannot backtrack and
   are skipped.
4. **Polynomial check (IDA).** Look for two loops `p` and `q` with one string `w` that loops
   at `p`, moves from `p` to `q`, and loops at `q`: a path from `(p, p, q)` to `(p, q, q)` in
   the triple product. Links chain; a chain of k links costs about n^(k+1).
5. **Attack.** For the winning witness, build `prefix + pump * n + suffix`: the shortest
   path to the loop, the ambiguous string, and a suffix that makes the match fail. The
   attack is accepted only if the linear-time NFA simulator finds no match starting before
   the suffix for n in 1, 2, 3, 4 and 7, which is the condition for the engine to do all the
   work. If no attack is found, the loop is reported as ambiguous but harmless.
6. **Confirm** (`--confirm`). Each input size runs the call the pattern was analyzed for
   (`re.search`, or `re.match` and `re.fullmatch` under `--mode`) in its own
   `python -I -S` child through `subprocess.run(timeout=...)`, which kills the child at the
   cap. The parent never runs the vulnerable pattern. The last four sizes above the
   noise floor give a median ratio per extra pump (exponential) or a median log-log slope
   (polynomial), so one slow run on a busy machine does not decide the answer.
7. **Rewrite.** Candidate fixes (flatten a nested quantifier, merge single-character
   branches into one class, drop a duplicate branch, factor a common prefix, make the loop
   possessive, drop a leading loop that a search already covers) are re-analyzed and kept
   only if they are strictly lower risk and give the same match or no match as the
   original on 240 seeded samples plus 7 attack strings. That is a check on which strings
   match, not on the matched text: dropping a leading loop makes the match shorter (fine
   for a test, wrong inside `re.sub`), and flattening a nested loop can change what a
   capture group holds. The rewrite's explanation says so when it applies.

The browser playground's analyzer is a line-for-line JavaScript port in
[`docs/js/`](docs/js/). It runs the attack in a Web Worker and terminates the worker at the time cap, which is the
only way to stop a runaway `RegExp` in a page. `node --test` checks that the port produces
the same report as Python for every corpus pattern.

**Every way it tries** (browser only) plays the backtracking back. `walk.js` is a small
backtracking matcher that records how it cut the text each time it hit a dead end; each way
is one row, each colour one block, so a nested loop weaves a pattern that doubles with every
repeat you add. Drag over the rows to see any single way. The count is of distinct
consecutive readings, not engine steps, and real engines skip some of them. Tests check that
the walker finds the same match, at the same place, as V8 on the corpus.

## Definitions

| term | meaning |
|---|---|
| backtracking engine | an engine that tries alternatives one at a time and backs up on failure: Python `re`, JavaScript, Java, Ruby, PCRE. RE2 and Rust's `regex` are not backtracking |
| ReDoS | denial of service from a pattern whose matching time grows faster than linearly on some input |
| EDA | exponential degree of ambiguity: some string can be read along exponentially many paths, so a failing match costs about 2^n steps |
| IDA | infinite degree of ambiguity of polynomial order: about n^d paths, so a failing match costs about n^d steps |
| degree | the d in n^d for a polynomial verdict |
| attack string | `prefix + pump * n + suffix`, where the pump is the ambiguous part and the suffix forces the match to fail |
| proven | the verdict used only constructs the model handles exactly; lookaround and backreferences make it "not proven" |
| flavor | which engine is modeled: `python` (CPython folds `(a\|b)` into the class `[ab]`) or `generic` (JavaScript, Java, Ruby, PCRE keep the branches) |
| search retry | an unanchored search restarts at each of the n offsets, so a single loop that rescans the rest of the input costs n^2 |
| atomic, possessive | `(?>...)` and `*+`, `++`, `?+`: once matched, never give characters back, so they cannot be the source of backtracking |
| severity | high for exponential, medium for n^3 and above, low for n^2 |

## Screenshots

| | |
|---|---|
| ![Playground with an exponential pattern, its parse tree and a verified rewrite](docs/media/playground.png) | ![Corpus view with precision, recall and every labelled pattern](docs/media/corpus.png) |
| ![How it works, dark theme](docs/media/how-dark.png) | ![The playground on a phone, dark theme, racing a polynomial pattern](docs/media/mobile-dark.png) |

## Limitations

- **Lookaround and backreferences are not proven.** Lookaround is treated as always true
  and a backreference as a copy of its group's pattern. Verdicts that depend on them are
  marked "not proven", get no rewrite, and account for four of the five corpus misses.
- **Counted repeats above 32** (`{1,100}`) are modeled as unbounded loops, which can flag a
  pattern whose real worst case is bounded.
- **Classes are ASCII.** `\w`, `\d` and `\s` are modeled as their ASCII sets, and Unicode
  property escapes such as `\p{L}` are reported as "not parsed". Attack strings are ASCII,
  so this does not hide an attack, but a verdict can differ for patterns that only go wrong
  on non-ASCII text.
- **Engines differ.** CPython folds an alternation of single characters into one class, so
  `^(\w|\d)+$` is only n^2 in Python but exponential in V8; pick the model with `--flavor`
  or the switch above the race. `(a|ab)*c` is polynomial, not exponential, in both.
- **Analysis budgets.** A loop with more than 160 states, or a triple-product search past
  60,000 nodes, is skipped. When that happens the report says so in a note, and a safe
  verdict is marked "not proven".
- **Atomic groups in the simulator.** The NFA simulator decides the regular language and
  ignores atomicity (an atomic group can only shrink the language). The ambiguity pass does
  respect it.
- **Timing measures one engine.** `--confirm` times CPython; the playground times the
  browser's engine. Neither says anything about Java or Ruby.
- **`scan` only sees literals.** Patterns built from variables or string concatenation are
  not found.

## Tests

The suite has **1576** tests, run on Ubuntu and Windows with Python 3.11 and 3.14, plus 276
`node --test` tests on Node 20 and 22. Most of the count is parametrized over the corpus, so
here is where it comes from:

| file | tests | what they check |
|---|---|---|
| `test_corpus.py` | 425 | per entry: compiles in `re`, verdict matches the label (the 5 misses pinned), hand probe is a failing input, synthesized attack is rejected; score, schema, timing file covers every label |
| `test_hygiene.py` | 303 | per text file: no em dash, CR, BOM, drive-letter path, home folder, unlisted URL or secret-like string; no `hash()`, only seeded `random.Random`; typed, documented, stdlib-only source |
| `test_rewrite.py` | 262 | per verified rewrite: lower risk, same strings in `re` on a second seed, fast on the attack; candidate texts; branch order kept; span-changing rules flagged; seeded sampling |
| `test_nfa.py` | 179 | simulator against `re.search` and `re.match` at every offset, on 30 patterns and every lookaround-free corpus entry; anchors, modes, budgets |
| `test_analyze.py` | 93 | verdict, degree, culprit span, explanation and attack for 17 vulnerable and 14 safe patterns; flavors, modes, unproven notes, budget notes, severity |
| `test_parser.py` | 85 | valid and invalid syntax against `re`, spans, groups, flags, verbose mode, ignore-case before negation |
| `test_charset.py` | 56 | range algebra against Python sets, representatives, printed classes round-tripping through `re` |
| `test_scan.py` | 53 | extraction from each language, positions, comments, strings and template literals, directory walking, paths relative to the working directory |
| `test_readme.py` | 49 | every number, flag, command and file this README mentions; the Actions snippet parses |
| `test_cli.py` | 27 | exit codes, formats, `--fail-on`, `--mode`, `--confirm`, SARIF to a file, `python -m regex_race` |
| `test_output.py` | 21 | text with caret, summary line, JSON, SARIF structure and levels, the fail gate |
| `test_confirm.py` | 19 | real child processes: a runaway child is killed at the cap; the timed call follows the mode; the growth fit |
| `test_fixtures.py` | 4 | the files the browser and the JS tests read are regenerated from the current Python code |

Run them:

```sh
python -m pip install -e ".[dev]"
ruff check .
python -m pytest -q
node --test tests/js/*.test.mjs
python tools/verify_corpus.py docs/data/verify.json   # re-time every hand probe in CPython
python tools/make_fixtures.py      # regenerate the JS fixture and docs/data/corpus.json
```

## Layout

```text
src/regex_race/     parser, NFA, ambiguity, analyze, rewrite, confirm, scan, output, cli
src/regex_race/data/corpus.jsonl    the 129 labelled patterns with their timing probes
docs/               the playground (GitHub Pages): index.html, style.css, js/, data/, media/
tests/              pytest suite; tests/js/ holds the node --test parity suite
tools/              verify_corpus.py, make_fixtures.py, capture.mjs (README media)
```

## License

MIT, see [LICENSE](LICENSE).
