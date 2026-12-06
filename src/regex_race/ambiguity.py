"""Exponential (EDA) and infinite polynomial (IDA) degree of ambiguity on the epsilon-free NFA.

EDA: inside one strongly connected component there is a state p and a string w with two
different paths p -> p reading w. Found either as a transition reached by two distinct
epsilon paths (nested quantifiers) or, in the product automaton, as a diagonal pair (p, p)
sharing a component with an off-diagonal pair (u, v), u != v (overlapping alternatives).

IDA: two components S1 and S2 with states p in S1, q in S2 and one string w that loops
p -> p, moves p -> q and loops q -> q. Found as a path (p, p, q) -> (p, q, q) in the triple
product. A chain of k such links means the backtracker can try about n^(k+1) splits.

States inside an atomic group or a possessive quantifier never backtrack, so they cannot be
the state where two paths fork.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from .charset import CharSet
from .nfa import NFA, SEARCH_LOOP, Trans

MAX_PRODUCT_STATES = 160
MAX_TRIPLE_NODES = 60_000


@dataclass
class Witness:
    """A pumpable loop. path holds the character sets read, in order."""

    kind: str  # "exp" or "link"
    p: int
    q: int
    path: list[CharSet]
    states: set[int] = field(default_factory=set)
    backs: set[int] = field(default_factory=set)
    via: str = ""  # "multiplicity", "product" or "triple"


@dataclass
class Graph:
    """The epsilon-free graph with its strongly connected components."""

    nfa: NFA
    trans: list[Trans]
    nodes: list[int]
    out: dict[int, list[Trans]]
    comp: dict[int, int]
    comps: list[list[int]]
    skipped: list[str] = field(default_factory=list)  # searches cut short by a budget

    @classmethod
    def build(cls, nfa: NFA) -> Graph:
        trans = nfa.eps_free()
        nodes = nfa.important()
        out: dict[int, list[Trans]] = {n: [] for n in nodes}
        for t in trans:
            out[t.src].append(t)
        comps = tarjan(nodes, {n: [t.target for t in out[n]] for n in nodes})
        comp = {s: i for i, c in enumerate(comps) for s in c}
        return cls(nfa, trans, nodes, out, comp, comps)

    def skip(self, why: str) -> None:
        if why not in self.skipped:
            self.skipped.append(why)

    def internal(self, ci: int) -> list[Trans]:
        members = self.comps[ci]
        return [t for s in members for t in self.out[s] if self.comp[t.target] == ci]

    def nontrivial(self) -> list[int]:
        return [i for i in range(len(self.comps)) if self.internal(i)]

    def atomic(self, s: int) -> bool:
        return self.nfa.states[s].atomic >= 0

    def reach(self, src: int) -> set[int]:
        seen = {src}
        todo = [src]
        while todo:
            s = todo.pop()
            for t in self.out[s]:
                if t.target not in seen:
                    seen.add(t.target)
                    todo.append(t.target)
        return seen

    def path(self, src: int, dst: int, within: set[int] | None = None) -> list[Trans] | None:
        """Shortest transition path src -> dst (empty when equal), optionally inside a set."""
        if src == dst:
            return []
        prev: dict[int, Trans] = {}
        seen = {src}
        dq = deque([src])
        while dq:
            s = dq.popleft()
            for t in self.out[s]:
                if t.target in seen or (within is not None and t.target not in within):
                    continue
                seen.add(t.target)
                prev[t.target] = t
                if t.target == dst:
                    out = []
                    cur = dst
                    while cur != src:
                        out.append(prev[cur])
                        cur = prev[cur].src
                    return out[::-1]
                dq.append(t.target)
        return None


def tarjan(nodes: list[int], adj: dict[int, list[int]]) -> list[list[int]]:
    """Strongly connected components, iterative, in a deterministic order (sorted members)."""
    index: dict[int, int] = {}
    low: dict[int, int] = {}
    on: set[int] = set()
    stack: list[int] = []
    comps: list[list[int]] = []
    counter = 0
    for root in nodes:
        if root in index:
            continue
        work = [(root, 0)]
        index[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on.add(root)
        while work:
            v, i = work[-1]
            succ = adj.get(v, [])
            if i < len(succ):
                work[-1] = (v, i + 1)
                w = succ[i]
                if w not in index:
                    index[w] = low[w] = counter
                    counter += 1
                    stack.append(w)
                    on.add(w)
                    work.append((w, 0))
                elif w in on:
                    low[v] = min(low[v], index[w])
            else:
                work.pop()
                if work:
                    u = work[-1][0]
                    low[u] = min(low[u], low[v])
                if low[v] == index[v]:
                    comp = []
                    while True:
                        w = stack.pop()
                        on.discard(w)
                        comp.append(w)
                        if w == v:
                            break
                    comps.append(sorted(comp))
    comps.sort(key=lambda c: c[0])
    return comps


def find_eda(g: Graph) -> list[Witness]:
    """Every component with exponential ambiguity, one witness each, in component order."""
    found: list[Witness] = []
    for ci in g.nontrivial():
        w = _eda_in(g, ci)
        if w is not None:
            found.append(w)
    return found


def _eda_in(g: Graph, ci: int) -> Witness | None:
    members = set(g.comps[ci])
    internal = g.internal(ci)
    for t in internal:
        if t.mult >= 2 and not g.atomic(t.src):
            back = g.path(t.target, t.src, members)
            if back is None:
                continue
            cyc = [t, *back]
            backs = set().union(*t.backs)
            for c in back:
                backs |= c.backs[0]
            return Witness("exp", t.src, t.src, [c.cs for c in cyc],
                           {c.src for c in cyc} | {c.target for c in cyc}, backs, "multiplicity")
    if len(members) > MAX_PRODUCT_STATES:
        g.skip(f"a loop with more than {MAX_PRODUCT_STATES} states was not checked for "
               "exponential ambiguity")
        return None
    out: dict[int, list[Trans]] = {s: [] for s in members}
    for t in internal:
        out[t.src].append(t)
    # product graph reachable from the diagonal
    pnodes: list[tuple[int, int]] = [(s, s) for s in sorted(members)]
    seen = set(pnodes)
    padj: dict[tuple[int, int], list[tuple[tuple[int, int], CharSet, Trans, Trans]]] = {}
    i = 0
    while i < len(pnodes):
        u, v = pnodes[i]
        i += 1
        edges = []
        for t1 in out[u]:
            for t2 in out[v]:
                inter = t1.cs.intersect(t2.cs)
                if inter.empty():
                    continue
                nxt = (t1.target, t2.target)
                edges.append((nxt, inter, t1, t2))
                if nxt not in seen:
                    seen.add(nxt)
                    pnodes.append(nxt)
        padj[(u, v)] = edges
    order = sorted(pnodes)
    ids = {n: k for k, n in enumerate(order)}
    comps = tarjan(list(range(len(order))),
                   {ids[n]: [ids[e[0]] for e in padj[n]] for n in order})
    for comp in comps:
        nodes = [order[k] for k in comp]
        diag = [n for n in nodes if n[0] == n[1] and not g.atomic(n[0])]
        off = [n for n in nodes if n[0] != n[1]]
        if not diag or not off:
            continue
        inside = set(nodes)
        start, mid = diag[0], off[0]
        there = _ppath(padj, start, mid, inside)
        back = _ppath(padj, mid, start, inside)
        if there is None or back is None:
            continue
        cyc = there + back
        states = {e[2].src for e in cyc} | {e[3].src for e in cyc}
        backs: set[int] = set()
        for e in cyc:
            backs |= e[2].backs[0] | e[3].backs[0]
        return Witness("exp", start[0], start[0], [e[1] for e in cyc], states, backs, "product")
    return None


def _ppath(padj: dict, src: tuple[int, int], dst: tuple[int, int],
           inside: set[tuple[int, int]]) -> list | None:
    """Shortest product path src -> dst (src != dst) that stays inside one component."""
    prev: dict = {}
    seen = {src}
    dq = deque([src])
    while dq:
        n = dq.popleft()
        for e in padj[n]:
            nxt = e[0]
            if nxt not in inside or nxt in seen:
                continue
            seen.add(nxt)
            prev[nxt] = (n, e)
            if nxt == dst:
                path = []
                cur = dst
                while cur != src:
                    cur, edge = prev[cur]
                    path.append(edge)
                return path[::-1]
            dq.append(nxt)
    return None


def find_links(g: Graph) -> dict[tuple[int, int], list[Witness]]:
    """IDA links between components: (c1, c2) -> witnesses (one per state pair, up to 3)."""
    comps = g.nontrivial()
    links: dict[tuple[int, int], list[Witness]] = {}
    reach = {s: g.reach(s) for s in g.nodes}
    for c1 in comps:
        r: set[int] = set()
        for s in g.comps[c1]:
            r |= reach[s]
        for c2 in comps:
            if c2 == c1 or not any(s in r for s in g.comps[c2]):
                continue
            s2 = set(g.comps[c2])
            coreach = {s for s in g.nodes if not reach[s].isdisjoint(s2)}
            ws = _links_between(g, c1, c2, coreach)
            if ws:
                links[(c1, c2)] = ws
    return links


def _links_between(g: Graph, c1: int, c2: int, coreach: set[int]) -> list[Witness]:
    s1, s2 = set(g.comps[c1]), set(g.comps[c2])
    in1 = {s: [t for t in g.out[s] if t.target in s1] for s in s1}
    in2 = {s: [t for t in g.out[s] if t.target in s2] for s in s2}
    out: list[Witness] = []
    for p in sorted(s1):
        if g.atomic(p):
            continue
        for q in sorted(s2):
            w = _triple(g, in1, in2, coreach, p, q)
            if w is not None:
                out.append(w)
                if len(out) >= 3:
                    return out
    return out


def _triple(g: Graph, in1: dict, in2: dict, coreach: set[int], p: int, q: int) -> Witness | None:
    start = (p, p, q)
    goal = (p, q, q)
    prev: dict[tuple[int, int, int], tuple[tuple[int, int, int], CharSet]] = {}
    seen = {start}
    dq = deque([start])
    while dq:
        node = dq.popleft()
        a, b, c = node
        for t1 in in1[a]:
            for t2 in g.out[b]:
                if t2.target not in coreach:
                    continue
                i12 = t1.cs.intersect(t2.cs)
                if i12.empty():
                    continue
                for t3 in in2[c]:
                    inter = i12.intersect(t3.cs)
                    if inter.empty():
                        continue
                    nxt = (t1.target, t2.target, t3.target)
                    if nxt == goal:
                        path = [inter]
                        cur = node
                        while cur != start:
                            cur, cs = prev[cur]
                            path.append(cs)
                        return Witness("link", p, q, path[::-1], {p, q}, set(), "triple")
                    if nxt in seen:
                        continue
                    seen.add(nxt)
                    if len(seen) > MAX_TRIPLE_NODES:
                        g.skip(f"a search for polynomial ambiguity stopped at "
                               f"{MAX_TRIPLE_NODES:,} nodes")
                        return None
                    prev[nxt] = (node, inter)
                    dq.append(nxt)
    return None


def chains(links: dict[tuple[int, int], list[Witness]],
           limit: int = 64) -> list[list[tuple[int, int]]]:
    """Chains of links c1 => c2 => c3 ..., longest first, deterministic order."""
    succ: dict[int, list[int]] = {}
    for a, b in sorted(links):
        succ.setdefault(a, []).append(b)
    found: list[list[tuple[int, int]]] = []

    def walk(c: int, acc: list[tuple[int, int]]) -> None:
        if len(found) >= limit * 4:
            return
        nexts = succ.get(c, [])
        if acc:
            found.append(list(acc))
        for n in nexts:
            acc.append((c, n))
            walk(n, acc)
            acc.pop()

    for start in sorted(succ):
        walk(start, [])
    found.sort(key=lambda ch: (-len(ch), ch))
    return found[:limit]


def is_search_link(g: Graph, w: Witness) -> bool:
    return g.nfa.states[w.p].repeats == (SEARCH_LOOP,)
