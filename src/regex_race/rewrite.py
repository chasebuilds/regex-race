"""Safe rewrites for known ReDoS shapes, each one checked before it is suggested.

A candidate is kept only if (1) the static analysis rates it strictly less severe than the
original and (2) it gives the same answer as the original, match or no match under the
call being modeled (re.search, re.match or re.fullmatch), on a seeded random sample of
strings plus the attack string at several pump counts. The original is evaluated with the
linear-time NFA simulator, so the check never hangs. Agreement is on whether a match
exists, not on the matched text: each rule's explanation says when the span or a capture
group can differ, and SPAN_RULES lists the rules that change the span.
"""

from __future__ import annotations

import random
import re

from .charset import ORDERS, CharSet
from .nfa import NFA
from .parser import Node, Regex

SEED = 20260
SAMPLES = 240
# Rules whose rewrite finds a match on the same strings but not the same text: callers that
# use the matched text (re.sub, split, findall, String.replace) should not get them.
SPAN_RULES = frozenset({"drop-leading-loop"})
PY_FLAGS = {"i": re.IGNORECASE, "s": re.DOTALL, "m": re.MULTILINE, "x": re.VERBOSE}


def py_flags(flags: str) -> int:
    out = 0
    for ch in flags:
        out |= PY_FLAGS.get(ch, 0)
    return out


def _strip(n: Node) -> Node:
    while n.kind == "group" and n.items:
        n = n.item
    return n


def _items(n: Node) -> list[Node]:
    n = _strip(n)
    return list(n.items) if n.kind == "seq" else [n]


def candidates(rx: Regex, culprit: int, loops: list[int], kind: str) -> list[tuple[str, str, str]]:
    """(pattern, rule, why) candidates in the order they should be tried."""
    src = rx.source

    def text(n: Node) -> str:
        return src[n.start:n.end]

    def put(n: Node, new: str) -> str:
        return src[:n.start] + new + src[n.end:]

    out: list[tuple[str, str, str]] = []
    if culprit < 0:
        return out
    node = rx.node(culprit)
    if node.kind == "repeat" and node.max is None:
        inner = _strip(node.item)
        if inner.kind == "repeat" and inner.max is None:
            q = "+" if node.min >= 1 and inner.min >= 1 else "*"
            body = text(inner.item) + q
            wrapped = src[node.item.start:inner.start] + body + src[inner.end:node.item.end]
            groups = any(d.kind == "group" and d.index for d in node.item.walk())
            out.append((put(node, wrapped), "flatten-nested-quantifier",
                        f"`{text(node)}` repeats a loop inside a loop; one loop matches the "
                        "same strings" + (", though a capture group inside it can hold a "
                                          "different part of the match" if groups else "")))
    alts = [d for d in node.walk() if d.kind == "alt"]
    for alt in alts[:1]:
        branches = alt.items
        if all(_strip(b).kind == "char" for b in branches):
            merged = CharSet()
            for b in branches:
                cs = _strip(b).cs
                assert cs is not None
                merged = merged.union(cs)
            out.append((put(alt, merged.describe()), "merge-alternation",
                        "the branches are single characters, so one character class "
                        "matches them without a choice"))
        seen: list[str] = []
        for b in branches:
            if text(b) not in seen:
                seen.append(text(b))
        if len(seen) < len(branches):
            out.append((put(alt, "|".join(seen)), "remove-duplicate-branch",
                        "two branches are identical; keeping one removes the choice"))
        if len(branches) == 2:
            a, b = _items(branches[0]), _items(branches[1])
            k = 0
            while k < min(len(a), len(b)) and text(a[k]) == text(b[k]):
                k += 1
            if k > 0:
                head = src[a[0].start:a[k - 1].end]
                ra = src[a[k].start:a[-1].end] if k < len(a) else ""
                rb = src[b[k].start:b[-1].end] if k < len(b) else ""
                if not ra or not rb:
                    tail = ra or rb
                    # the shorter branch first means the original prefers it: keep that order
                    lazy = "?" if not ra else ""
                    new = f"{head}(?:{tail})?{lazy}" if tail else head
                else:
                    new = f"{head}(?:{ra}|{rb})"
                out.append((put(alt, new), "factor-common-prefix",
                            "both branches start the same way; reading the shared part once "
                            "makes the choice explicit"))
    targets = [rx.node(i) for i in loops] if loops else [node]
    if node not in targets:
        targets.insert(0, node)
    for t in targets:
        if t.kind == "repeat" and t.mode != "possessive":
            q = text(t)
            new = q[:-1] + "+" if t.mode == "lazy" else q + "+"
            out.append((put(t, new), "possessive-quantifier",
                        f"`{new}` never gives characters back, so the engine cannot retry "
                        "other splits (possessive: Python 3.11+, Java, PCRE, Ruby; not "
                        "JavaScript)"))
    if kind == "search-retry":
        first = _items(rx.root)[0]
        if first.kind == "repeat" and first.id in loops and first.mode != "possessive":
            once = "" if first.min == 0 else text(first.item) + (
                "" if first.min == 1 else "{" + str(first.min) + "}")
            out.append((put(first, once), "drop-leading-loop",
                        "a search already tries every start offset, so the leading loop adds "
                        "only rescans; the same strings contain a match, but the match is "
                        "shorter, so use it only where the code tests for a match, not where "
                        "it uses the matched text (sub, split, findall, replace)"))
    uniq: list[tuple[str, str, str]] = []
    for c in out:
        if c[0] != src and all(c[0] != u[0] for u in uniq):
            uniq.append(c)
    return uniq


def samples(rx: Regex, nfa: NFA, extra: list[str], seed: int = SEED,
            count: int = SAMPLES) -> list[str]:
    """Seeded strings: random walks through the NFA (often matching), mutations of those,
    and random strings over the pattern's own alphabet."""
    rng = random.Random(seed)
    alphabet: list[str] = []
    for st in nfa.states:
        for e in st.edges:
            if e.kind == "char" and e.cs is not None and e.tag < 0:
                for o in range(len(ORDERS)):
                    ch = e.cs.pick(o)
                    if ch not in alphabet:
                        alphabet.append(ch)
    for ch in "! \n":
        if ch not in alphabet:
            alphabet.append(ch)
    alphabet = alphabet[:24]
    out: list[str] = list(extra)
    for i in range(count):
        if i % 2 == 0:
            s = _walk(nfa, rng, alphabet)
            if rng.random() < 0.5 and alphabet:
                s = _mutate(s, rng, alphabet)
        else:
            s = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 21)))
        out.append(s)
    return out


def _walk(nfa: NFA, rng: random.Random, alphabet: list[str]) -> str:
    s = nfa.start
    if nfa.search_loop >= 0:
        s = nfa.states[s].edges[1].target
    chars: list[str] = []
    for _ in range(200):
        if s == nfa.final and (rng.random() < 0.6 or not nfa.states[s].edges):
            break
        edges = nfa.states[s].edges
        if not edges:
            break
        e = rng.choice(edges)
        if e.kind == "char" and e.cs is not None:
            fits = [c for c in alphabet if e.cs.contains(c)]
            chars.append(rng.choice(fits) if fits else e.cs.pick(0))
            if len(chars) > 30:
                break
        s = e.target
    return "".join(chars)


def _mutate(s: str, rng: random.Random, alphabet: list[str]) -> str:
    op = rng.randrange(3)
    pos = rng.randrange(len(s) + 1)
    ch = rng.choice(alphabet)
    if op == 0:
        return s[:pos] + ch + s[pos:]
    if op == 1 and s:
        pos = min(pos, len(s) - 1)
        return s[:pos] + s[pos + 1:]
    if s:
        pos = min(pos, len(s) - 1)
        return s[:pos] + ch + s[pos + 1:]
    return ch


def suggest(rx: Regex, nfa: NFA, rep: object, mode: str = "search",
            possessive: bool = True, spans: bool = False) -> list[dict]:
    """Verified rewrites for a vulnerable report, best first (at most two). spans=True means
    the caller uses the matched text, so rules in SPAN_RULES are left out."""
    from .analyze import SEVERITY_RANK, Report, analyze

    assert isinstance(rep, Report)
    attack = rep.attack
    extra = [attack.build(k) for k in range(0, 7)] if attack else []
    pool = samples(rx, nfa, extra)
    out: list[dict] = []
    for pattern, rule, why in candidates(rx, rep.culprit, rep.loops, rep.kind):
        if (rule == "possessive-quantifier" and not possessive) or (spans and rule in SPAN_RULES):
            continue
        after = analyze(pattern, rep.flags, flavor=rep.flavor, mode=mode)
        if after.verdict == "error" or not after.proven:
            continue
        if SEVERITY_RANK[after.severity] >= SEVERITY_RANK[rep.severity]:
            continue
        try:
            compiled = re.compile(pattern, py_flags(rep.flags))
        except re.error:
            continue
        run = getattr(compiled, mode)
        if all(nfa.matches(s) == (run(s) is not None) for s in pool):
            out.append({"pattern": pattern, "rule": rule, "why": why,
                        "complexity": after.complexity, "checked": len(pool)})
            if len(out) == 2:
                break
    return out
