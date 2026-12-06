"""Thompson NFA construction, an exact set-based simulator, and the epsilon-free graph.

The simulator runs in time linear in the input, so it can answer "does the pattern match
this string" for attack strings that would hang a backtracking engine. The epsilon-free
graph keeps one transition per distinct epsilon path (capped at two), which is what turns
nested quantifiers such as (a*)* into visible parallel edges for the ambiguity checks.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .charset import WORD, CharSet
from .parser import Node, Regex

REPEAT_CAP = 32
SEARCH_LOOP = -2
DFS_BUDGET = 50_000

# Assertions the static graph may pass through. End-of-input ones are dropped there: no
# character can be consumed after them, so they never take part in a pumped loop.
STATIC_PASS = {"bol", "mbol", "start", "wordb", "nwordb"}


@dataclass
class Edge:
    """kind is eps, char or assert. tag is the repeat id for a loop's back edge, else -1."""

    kind: str
    target: int
    cs: CharSet | None = None
    akind: str = ""
    tag: int = -1


@dataclass
class State:
    edges: list[Edge] = field(default_factory=list)
    repeats: tuple[int, ...] = ()
    atomic: int = -1


@dataclass
class Trans:
    """One epsilon-free transition from important state src to target on cs."""

    src: int
    cs: CharSet
    target: int
    mult: int
    backs: list[frozenset[int]]


class NFA:
    """A Thompson NFA for a parsed regex, with an optional implicit search loop in front."""

    def __init__(self, rx: Regex, search: bool = True, flavor: str = "python",
                 full: bool = False) -> None:
        self.rx = rx
        # CPython's parser folds an alternation of single characters or positive classes
        # into one class, which removes the choice; other engines keep the branches. When
        # every branch is identical CPython first factors out the common prefix instead,
        # leaving empty branches, so (a|a)* stays ambiguous.
        self.merge = flavor == "python"
        self.states: list[State] = []
        self.repeat_stack: list[int] = []
        self.atomic_stack: list[int] = []
        self.lossy = False
        self.capped = False  # the epsilon-path search hit DFS_BUDGET
        self.anchored = anchored(rx.root)
        self.search_loop = -1
        if search and not self.anchored:
            loop = self.new()
            self.states[loop].repeats = (SEARCH_LOOP,)
            self.search_loop = loop
            body_s, body_e = self.build(rx.root)
            self.add(loop, Edge("char", loop, cs=CharSet.any(), tag=SEARCH_LOOP))
            self.add(loop, Edge("eps", body_s))
            self.start, self.final = loop, body_e
            self.body = body_s
        else:
            self.start, self.final = self.build(rx.root)
            self.body = self.start
        if full:  # re.fullmatch: the match must also end at the end of the text
            end = self.new()
            self.add(self.final, Edge("assert", end, akind="end"))
            self.final = end
        self.groups = {n.index: n for n in rx.nodes if n.kind == "group" and n.index}

    def new(self) -> int:
        st = State(repeats=tuple(self.repeat_stack),
                   atomic=self.atomic_stack[-1] if self.atomic_stack else -1)
        self.states.append(st)
        return len(self.states) - 1

    def add(self, s: int, e: Edge) -> None:
        self.states[s].edges.append(e)

    def eps(self, a: int, b: int, tag: int = -1) -> None:
        self.add(a, Edge("eps", b, tag=tag))

    def build(self, n: Node) -> tuple[int, int]:
        k = n.kind
        if k == "char":
            s, e = self.new(), self.new()
            self.add(s, Edge("char", e, cs=n.cs))
            return s, e
        if k == "seq":
            s, e = self.build(n.items[0])
            for item in n.items[1:]:
                s2, e2 = self.build(item)
                self.eps(e, s2)
                e = e2
            return s, e
        if k == "alt" and self.merge and all(c.kind == "char" and c.merge for c in n.items) \
                and len({self.rx.source[c.start:c.end] for c in n.items}) > 1:
            merged = CharSet()
            for c in n.items:
                assert c.cs is not None
                merged = merged.union(c.cs)
            s, e = self.new(), self.new()
            self.add(s, Edge("char", e, cs=merged))
            return s, e
        if k == "alt":
            s, e = self.new(), self.new()
            for item in n.items:
                bs, be = self.build(item)
                self.eps(s, bs)
                self.eps(be, e)
            return s, e
        if k == "group":
            return self.build(n.item)
        if k == "atomic":
            self.atomic_stack.append(n.id)
            try:
                return self.build(n.item)
            finally:
                self.atomic_stack.pop()
        if k == "repeat":
            if n.mode == "possessive":
                self.atomic_stack.append(n.id)
            self.repeat_stack.append(n.id)
            try:
                return self.build_repeat(n)
            finally:
                self.repeat_stack.pop()
                if n.mode == "possessive":
                    self.atomic_stack.pop()
        if k == "assert":
            s, e = self.new(), self.new()
            self.add(s, Edge("assert", e, akind=n.akind))
            return s, e
        if k == "look":
            self.lossy = True
            s = self.new()
            return s, s
        if k == "backref":
            self.lossy = True
            group = self.groups_by_index().get(n.ref)
            if group is None:
                s = self.new()
                return s, s
            return self.build(group.item)
        s = self.new()
        return s, s

    def groups_by_index(self) -> dict[int, Node]:
        return {g.index: g for g in self.rx.nodes if g.kind == "group" and g.index}

    def build_repeat(self, n: Node) -> tuple[int, int]:
        lo = min(n.min, REPEAT_CAP)
        hi = n.max
        if hi is not None and hi > REPEAT_CAP:
            hi = None
        s = e = self.new()
        for _ in range(lo):
            bs, be = self.build(n.item)
            self.eps(e, bs)
            e = be
        if hi is None:
            loop = self.new()
            self.eps(e, loop)
            bs, be = self.build(n.item)
            self.eps(loop, bs)
            self.eps(be, loop, tag=n.id)
            out = self.new()
            self.eps(loop, out)
            return s, out
        out = self.new()
        tail = e
        for _ in range(hi - lo):
            bs, be = self.build(n.item)
            self.eps(tail, bs)
            self.eps(tail, out)
            tail = be
        self.eps(tail, out)
        return s, out

    # ---- simulation -------------------------------------------------------------

    def closure(self, seeds: list[int], text: str, pos: int) -> set[int]:
        seen = set(seeds)
        stack = list(seeds)
        while stack:
            s = stack.pop()
            for e in self.states[s].edges:
                if e.kind == "char" or e.target in seen:
                    continue
                if e.kind == "assert" and not holds(e.akind, text, pos):
                    continue
                seen.add(e.target)
                stack.append(e.target)
        return seen

    def matches(self, text: str) -> bool:
        """re.search semantics (re.match when the pattern is anchored): any match at all."""
        cur = self.closure([self.start], text, 0)
        if self.final in cur:
            return True
        for pos, ch in enumerate(text):
            nxt = []
            for s in sorted(cur):
                for e in self.states[s].edges:
                    if e.kind == "char" and e.cs is not None and e.cs.contains(ch):
                        nxt.append(e.target)
            if not nxt:
                return False
            cur = self.closure(nxt, text, pos + 1)
            if self.final in cur:
                return True
        return False

    def match_from(self, text: str, i: int) -> bool:
        """Whether a match starts exactly at offset i (what one backtracking attempt tries)."""
        cur = self.closure([self.body], text, i)
        if self.final in cur:
            return True
        for pos in range(i, len(text)):
            ch = text[pos]
            nxt = []
            for s in sorted(cur):
                for e in self.states[s].edges:
                    if e.kind == "char" and e.cs is not None and e.cs.contains(ch):
                        nxt.append(e.target)
            if not nxt:
                return False
            cur = self.closure(nxt, text, pos + 1)
            if self.final in cur:
                return True
        return False

    def first_start(self, text: str, before: int) -> int | None:
        """The leftmost offset below ``before`` where re.search would find a match."""
        last = 0 if self.search_loop < 0 else before - 1
        for i in range(0, min(last, len(text)) + 1):
            if i < before and self.match_from(text, i):
                return i
        return None

    # ---- epsilon-free graph -----------------------------------------------------

    def important(self) -> list[int]:
        targets = {self.start}
        for st in self.states:
            for e in st.edges:
                if e.kind == "char":
                    targets.add(e.target)
        return sorted(targets)

    def eps_free(self) -> list[Trans]:
        out: list[Trans] = []
        for p in self.important():
            found: dict[tuple[int, int], list[frozenset[int]]] = {}
            budget = [DFS_BUDGET]
            self._paths(p, [], found, budget)
            if budget[0] < 0:
                self.capped = True
            for (s, i), backs in sorted(found.items()):
                e = self.states[s].edges[i]
                assert e.cs is not None
                out.append(Trans(p, e.cs, e.target, len(backs), backs))
        return out

    def _paths(self, s: int, tags: list[int],
               found: dict[tuple[int, int], list[frozenset[int]]], budget: list[int]) -> None:
        """Enumerate epsilon paths from s. A path may take each loop's back edge at most once:
        taking it twice without reading a character is an empty iteration, which backtracking
        engines refuse. Every epsilon cycle passes a back edge, so this terminates."""
        budget[0] -= 1
        if budget[0] < 0:
            return
        for i, e in enumerate(self.states[s].edges):
            if e.kind == "char":
                got = found.setdefault((s, i), [])
                if len(got) < 2:
                    got.append(frozenset(tags))
                continue
            if e.kind == "assert" and e.akind not in STATIC_PASS:
                continue
            if e.tag >= 0:
                if e.tag in tags:
                    continue
                tags.append(e.tag)
            self._paths(e.target, tags, found, budget)
            if e.tag >= 0:
                tags.pop()


def is_word(text: str, i: int) -> bool:
    return 0 <= i < len(text) and WORD.contains(text[i])


def holds(akind: str, text: str, pos: int) -> bool:
    """Whether a zero-width assertion holds at pos (Python re semantics)."""
    n = len(text)
    if akind in ("bol", "start"):
        return pos == 0
    if akind == "mbol":
        return pos == 0 or text[pos - 1] == "\n"
    if akind == "eol":
        return pos == n or (pos == n - 1 and text[pos] == "\n")
    if akind == "meol":
        return pos == n or text[pos] == "\n"
    if akind == "end":
        return pos == n
    if akind == "wordb":
        return is_word(text, pos - 1) != is_word(text, pos)
    if akind == "nwordb":
        return is_word(text, pos - 1) == is_word(text, pos)
    return True


def anchored(n: Node) -> bool:
    """True when every match must start at offset 0 (a leading ^ or \\A on every branch)."""
    k = n.kind
    if k == "assert":
        return n.akind in ("bol", "start")
    if k == "alt":
        return all(anchored(c) for c in n.items)
    if k in ("group", "atomic"):
        return anchored(n.item)
    if k == "repeat":
        return n.min >= 1 and anchored(n.item)
    if k == "seq":
        for item in n.items:
            if anchored(item):
                return True
            if not (item.kind == "look" or (item.kind == "assert"
                                            and item.akind in ("wordb", "nwordb"))):
                return False
    return False
