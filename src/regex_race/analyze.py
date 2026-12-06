"""Static ReDoS analysis of one pattern: verdict, degree, culprit span, attack, explanation.

A loop is reported only when an attack string is found and checked: prefix + pump * k +
suffix must be rejected by the pattern (under re.search semantics) for several k, using the
linear-time NFA simulator. An ambiguous loop whose pumped inputs always match cannot be
forced to backtrack, so it is noted but not reported.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .ambiguity import Graph, Witness, chains, find_eda, find_links, is_search_link
from .charset import ORDERS, CharSet
from .nfa import NFA, SEARCH_LOOP
from .parser import Node, ParseError, Regex, parse

CHECK_PUMPS = (1, 2, 3, 4, 7)
SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3}


@dataclass
class Attack:
    """attack(k) = prefix + pump_1 * k + glue_1 + ... + pump_m * k + glue_m + suffix."""

    prefix: str
    pumps: list[tuple[str, str]]
    suffix: str

    def build(self, k: int) -> str:
        return self.prefix + "".join(p * k + g for p, g in self.pumps) + self.suffix

    def to_dict(self) -> dict:
        return {"prefix": self.prefix, "pumps": [{"pump": p, "glue": g} for p, g in self.pumps],
                "suffix": self.suffix}

    @classmethod
    def from_dict(cls, d: dict) -> Attack:
        return cls(d["prefix"], [(x["pump"], x["glue"]) for x in d["pumps"]], d["suffix"])


@dataclass
class Report:
    pattern: str
    flags: str = ""
    flavor: str = "python"
    verdict: str = "safe"
    degree: int | None = 1
    kind: str = ""
    span: tuple[int, int] | None = None
    explain: str = ""
    attack: Attack | None = None
    proven: bool = True
    notes: list[str] = field(default_factory=list)
    rewrites: list[dict] = field(default_factory=list)
    error: str = ""
    culprit: int = -1
    loops: list[int] = field(default_factory=list)

    @property
    def severity(self) -> str:
        if self.verdict == "exponential":
            return "high"
        if self.verdict == "polynomial":
            return "medium" if (self.degree or 0) >= 3 else "low"
        return "none"

    @property
    def complexity(self) -> str:
        if self.verdict == "exponential":
            return "O(2^n)"
        if self.verdict == "polynomial":
            return f"O(n^{self.degree})"
        if self.verdict == "safe":
            return "O(n)"
        return "?"

    def to_dict(self) -> dict:
        return {
            "pattern": self.pattern,
            "flags": self.flags,
            "flavor": self.flavor,
            "verdict": self.verdict,
            "degree": self.degree,
            "complexity": self.complexity,
            "severity": self.severity,
            "kind": self.kind,
            "span": list(self.span) if self.span else None,
            "explain": self.explain,
            "attack": self.attack.to_dict() if self.attack else None,
            "proven": self.proven,
            "notes": list(self.notes),
            "rewrites": list(self.rewrites),
            "error": self.error,
        }


FLAVORS = ("python", "generic")


def analyze(pattern: str, flags: str = "", rewrites: bool = False,
            flavor: str = "python", mode: str = "search",
            possessive: bool = True, spans: bool = False) -> Report:
    """Analyze one pattern. flavor "python" models CPython's re (it folds alternations of
    single characters into one class); "generic" models other backtracking engines
    (JavaScript, Java, Ruby, PCRE). mode is how the pattern is applied: "search" tries
    every start offset, "match" only offset 0, "fullmatch" offset 0 through to the end.
    With rewrites=True, also propose verified rewrites; possessive=False leaves out the
    possessive-quantifier rewrite for engines without it (JavaScript), and spans=True leaves
    out rewrites that change the matched text (for re.sub, split, findall)."""
    rep = Report(pattern, flags, flavor=flavor)
    try:
        rx = parse(pattern, flags)
    except ParseError as e:
        rep.verdict, rep.degree, rep.error = "error", None, str(e)
        return rep
    nfa = NFA(rx, search=mode == "search", flavor=flavor, full=mode == "fullmatch")
    if nfa.lossy:
        rep.proven = False
        used = [w for w, k in (("backreferences", "backref"), ("lookaround", "look")) if rx.uses(k)]
        rep.notes.append(f"uses {' and '.join(used)}: modeled approximately, verdict not proven")
    g = Graph.build(nfa)
    suffixes = suffix_candidates(g)
    ambiguous_but_matching: list[str] = []
    for w in find_eda(g):
        atk = _attack_for(g, [[w]], suffixes)
        if atk is not None:
            rep.verdict, rep.degree, rep.attack = "exponential", None, atk
            _explain_eda(rep, rx, g, w)
            break
        ambiguous_but_matching.append(_loop_text(rx, g, w))
    if rep.verdict == "safe":
        links = find_links(g)
        for chain in chains(links):
            options = [links[pair] for pair in chain]
            atk = _attack_for(g, options, suffixes)
            if atk is None:
                continue
            rep.verdict, rep.degree, rep.attack = "polynomial", len(chain) + 1, atk
            _explain_ida(rep, rx, g, [opts[0] for opts in options], atk)
            break
    for text in ambiguous_but_matching:
        rep.notes.append(f"{text} is ambiguous, but every pumped input matched, so it cannot "
                         "be forced to fail")
    cut = list(g.skipped)
    if nfa.capped:
        cut.append("the epsilon paths of a state were only partly enumerated")
    if cut:
        rep.notes.append("analysis budget reached: " + "; ".join(cut)
                         + (", so the safe verdict is not proven" if rep.verdict == "safe" else ""))
        if rep.verdict == "safe":
            rep.proven = False
    if rep.verdict == "safe" and not rep.explain:
        rep.explain = ("No loop can be pumped into a failing match, so matching time grows "
                       "linearly with the input.")
    if rewrites and rep.verdict in ("exponential", "polynomial") and rep.proven:
        from .rewrite import suggest

        rep.rewrites = suggest(rx, nfa, rep, mode, possessive, spans)
    return rep


# ---- attack synthesis -----------------------------------------------------------

def suffix_candidates(g: Graph) -> list[str]:
    classes: list[CharSet] = []
    for t in g.trans:
        if t.cs not in classes and not (t.src == g.nfa.search_loop and t.target == t.src):
            classes.append(t.cs)
    union = CharSet()
    for cs in classes:
        union = union.union(cs)
    outside = union.negate()
    singles: list[str] = []
    if not outside.empty():
        for o in range(len(ORDERS)):
            singles.append(outside.pick(o))
    for o in range(len(ORDERS)):
        for cs in classes:
            singles.append(cs.pick(o))
            neg = cs.negate()
            if not neg.empty():
                singles.append(neg.pick(o))
    singles.extend(["!", " ", "\n", "a", "0", "_"])
    uniq: list[str] = []
    for ch in singles:
        if ch not in uniq:
            uniq.append(ch)
    uniq = uniq[:14]
    out = ["", *uniq]
    out.extend(a + b for a in uniq[:6] for b in uniq[:6])
    return out


def rejects(nfa: NFA, atk: Attack, pumps: tuple[int, ...] = CHECK_PUMPS) -> bool:
    """True when, for every k, no match starts before the suffix: every start offset the
    engine tries inside the pumped region has to fail, which is where the time goes."""
    for k in pumps:
        text = atk.build(k)
        if nfa.first_start(text, len(text) - len(atk.suffix)) is not None:
            return False
    return True


def _labels(path: list[CharSet], order: int) -> str:
    return "".join(cs.pick(order) for cs in path)


def _attack_for(g: Graph, options: list[list[Witness]], suffixes: list[str]) -> Attack | None:
    """Try witness choices, character orders and (for the search loop) a lead character
    until an attack is rejected for every k."""
    nfa = g.nfa
    tried: set[tuple] = set()
    leads = [""]
    if nfa.search_loop >= 0:
        leads += [s for s in suffixes if len(s) == 1]
    for pick in _choices(options):
        for lead, order in [(ld, o) for ld in leads for o in range(len(ORDERS))]:
            if lead and pick[0].p != nfa.search_loop:
                continue
            pre = g.path(nfa.start, pick[0].p)
            if pre is None:
                break
            prefix = lead + _labels([t.cs for t in pre], order)
            pumps: list[tuple[str, str]] = []
            ok = True
            for i, w in enumerate(pick):
                glue = ""
                if i + 1 < len(pick):
                    hop = g.path(w.q, pick[i + 1].p)
                    if hop is None:
                        ok = False
                        break
                    glue = _labels([t.cs for t in hop], order)
                pumps.append((_labels(w.path, order), glue))
            if not ok:
                break
            key = (prefix, tuple(pumps))
            if key in tried:
                continue
            tried.add(key)
            for suffix in suffixes:
                atk = Attack(prefix, pumps, suffix)
                if rejects(nfa, atk):
                    return _shorten(nfa, atk)
    return None


def _root(s: str) -> str:
    """The shortest u with s == u * m ("abab" -> "ab")."""
    for size in range(1, len(s)):
        if len(s) % size == 0 and s[:size] * (len(s) // size) == s:
            return s[:size]
    return s


def _shorten(nfa: NFA, atk: Attack) -> Attack:
    """Replace each pump by its primitive root when the attack still fails to match."""
    for i, (pump, glue) in enumerate(atk.pumps):
        root = _root(pump)
        if root != pump:
            pumps = list(atk.pumps)
            pumps[i] = (root, glue)
            trial = Attack(atk.prefix, pumps, atk.suffix)
            if rejects(nfa, trial):
                atk = trial
    return atk


def _choices(options: list[list[Witness]]) -> list[list[Witness]]:
    out: list[list[Witness]] = [[opts[0] for opts in options]]
    for i, opts in enumerate(options):
        for alt in opts[1:]:
            pick = [o[0] for o in options]
            pick[i] = alt
            out.append(pick)
    return out[:8]


# ---- explanation ------------------------------------------------------------------

def _common_repeats(g: Graph, states: set[int]) -> list[int]:
    lists = [g.nfa.states[s].repeats for s in sorted(states)]
    if not lists:
        return []
    common = [r for r in lists[0] if r != SEARCH_LOOP and all(r in rs for rs in lists[1:])]
    return common


def _culprit_eda(rx: Regex, g: Graph, w: Witness) -> Node | None:
    common = _common_repeats(g, w.states)
    used = [r for r in common if r in w.backs]
    if used:
        return rx.node(used[0])
    if common:
        return rx.node(common[-1])
    return None


def _loop_text(rx: Regex, g: Graph, w: Witness) -> str:
    n = _culprit_eda(rx, g, w)
    return f"`{rx.source[n.start:n.end]}`" if n else "a loop"


def _show(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace("\n", "\\n").replace("\t", "\\t") \
        .replace("\r", "\\r").replace('"', '\\"') + '"'


def _descendants(n: Node) -> list[Node]:
    return n.walk()[1:]


def _explain_eda(rep: Report, rx: Regex, g: Graph, w: Witness) -> None:
    node = _culprit_eda(rx, g, w)
    pump = rep.attack.pumps[0][0] if rep.attack else ""
    if node is None:
        rep.kind = "ambiguous-loop"
        rep.explain = (f"Two different paths read the same {_show(pump)} and return to the "
                       "same loop, so each repetition doubles the work on a failing input.")
        return
    rep.span = (node.start, node.end)
    rep.culprit = node.id
    text = rx.source[node.start:node.end]
    inner = [d for d in _descendants(node) if d.kind == "repeat" and d.max is None]
    alts = [d for d in _descendants(node) if d.kind == "alt"]
    if inner:
        rep.kind = "nested-quantifier"
        it = rx.source[inner[0].start:inner[0].end]
        rep.explain = (f"`{it}` repeats inside `{text}`, so a run of {_show(pump)} can be split "
                       "between the inner and outer loop in exponentially many ways, and the "
                       "engine tries every split before it gives up.")
    elif alts:
        rep.kind = "overlapping-alternation"
        branches = " and ".join(f"`{rx.source[b.start:b.end]}`" for b in alts[0].items[:2])
        rep.explain = (f"Inside `{text}` the branches {branches} can match the same "
                       f"{_show(pump)}, so every repetition doubles the paths the engine "
                       "tries on a failing input.")
    else:
        rep.kind = "ambiguous-loop"
        rep.explain = (f"`{text}` can read {_show(pump)} along two different paths, so every "
                       "repetition doubles the paths the engine tries on a failing input.")


def _scc_node(rx: Regex, g: Graph, state: int) -> Node | None:
    comp = g.comps[g.comp[state]]
    common = _common_repeats(g, set(comp))
    if common:
        return rx.node(common[0])
    reps = [r for r in g.nfa.states[state].repeats if r != SEARCH_LOOP]
    return rx.node(reps[-1]) if reps else None


def _explain_ida(rep: Report, rx: Regex, g: Graph, ws: list[Witness], atk: Attack) -> None:
    loops: list[Node] = []
    search = is_search_link(g, ws[0])
    if not search:
        n = _scc_node(rx, g, ws[0].p)
        if n is not None:
            loops.append(n)
    for w in ws:
        n = _scc_node(rx, g, w.q)
        if n is not None and all(n.id != m.id for m in loops):
            loops.append(n)
    d = rep.degree
    pump = atk.pumps[0][0]
    if loops:
        rep.span = (min(n.start for n in loops), max(n.end for n in loops))
        rep.culprit = loops[-1].id if search else loops[0].id
        rep.loops = [n.id for n in loops]
    names = ", ".join(f"`{rx.source[n.start:n.end]}`" for n in loops)
    if search and len(loops) == 1:
        rep.kind = "search-retry"
        rep.explain = (f"An unanchored search retries at each of the n start offsets and "
                       f"{names} rescans the rest of the run of {_show(pump)} from each one "
                       f"before the match fails: O(n^{d}) steps.")
    elif search:
        rep.kind = "search-retry"
        rep.explain = (f"An unanchored search retries at each start offset, and from each one "
                       f"{names} can divide the same run of {_show(pump)} in many ways before "
                       f"the match fails: O(n^{d}) steps.")
    else:
        rep.kind = "adjacent-loops"
        rep.explain = (f"{names} can all match the same run of {_show(pump)}, so the engine "
                       f"tries every way to divide it between them before the match fails: "
                       f"O(n^{d}) steps.")


def worst(reports: list[Report]) -> str:
    """The highest severity among reports."""
    best = "none"
    for r in reports:
        if SEVERITY_RANK[r.severity] > SEVERITY_RANK[best]:
            best = r.severity
    return best
