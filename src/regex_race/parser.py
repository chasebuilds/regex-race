"""A parser for the common regex subset shared by Python re, JavaScript and PCRE.

It keeps a source span on every node so findings can point at the exact text. Features the
analysis cannot prove things about (backreferences, lookaround) still parse; the node kinds
say so and the analyzer marks its verdict as unproven.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .charset import DIGIT, DOT, SPACE, WORD, CharSet

MAX_REPEAT = 1000


class ParseError(ValueError):
    """A pattern the parser does not accept, with the offset where it gave up."""

    def __init__(self, message: str, pos: int) -> None:
        super().__init__(f"{message} at offset {pos}")
        self.message = message
        self.pos = pos


@dataclass(eq=False)
class Node:
    """One AST node. Which fields matter depends on ``kind``.

    kinds: char, seq, alt, repeat, group, atomic, look, assert, backref, empty
    """

    kind: str
    start: int
    end: int
    id: int = -1
    items: list[Node] = field(default_factory=list)
    cs: CharSet | None = None
    min: int = 0
    max: int | None = None
    mode: str = "greedy"
    index: int | None = None
    name: str | None = None
    behind: bool = False
    negate: bool = False
    akind: str = ""
    ref: int = 0
    merge: bool = True  # char nodes: CPython may fold it into a class (not . or [^...])

    @property
    def item(self) -> Node:
        return self.items[0]

    def walk(self) -> list[Node]:
        out = [self]
        for child in self.items:
            out.extend(child.walk())
        return out


@dataclass
class Flags:
    """Global flags: i (ignore case), s (dot matches newline), m (multiline), x (verbose)."""

    i: bool = False
    s: bool = False
    m: bool = False
    x: bool = False

    @classmethod
    def parse(cls, text: str) -> Flags:
        f = cls()
        for ch in text:
            if ch in "ismx":
                setattr(f, ch, True)
            elif ch not in "gyuadL":
                raise ParseError(f"unknown flag {ch!r}", 0)
        return f

    def text(self) -> str:
        return "".join(c for c in "imsx" if getattr(self, c))


@dataclass
class Regex:
    """A parsed pattern: the tree, its source, flags and what it uses."""

    source: str
    root: Node
    flags: Flags
    groups: int
    names: dict[str, int]
    nodes: list[Node]

    def uses(self, kind: str) -> bool:
        return any(n.kind == kind for n in self.nodes)

    def node(self, nid: int) -> Node:
        return self.nodes[nid]


ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "f": "\f", "v": "\v", "a": "\a", "0": "\0"}
CLASS_ESCAPES = {"d": DIGIT, "D": DIGIT.negate(), "w": WORD, "W": WORD.negate(),
                 "s": SPACE, "S": SPACE.negate()}
ASSERT_ESCAPES = {"b": "wordb", "B": "nwordb", "A": "start", "Z": "end", "z": "end"}


class _Parser:
    def __init__(self, src: str, flags: Flags) -> None:
        self.src = src
        self.pos = 0
        self.flags = flags
        self.groups = 0
        self.names: dict[str, int] = {}
        self.nodes: list[Node] = []
        self.icase = [flags.i]
        self.dotall = [flags.s]
        self.open_groups: list[int] = []

    def node(self, kind: str, start: int, end: int, **kw: object) -> Node:
        n = Node(kind, start, end, id=len(self.nodes), **kw)  # type: ignore[arg-type]
        self.nodes.append(n)
        return n

    def peek(self, k: int = 0) -> str:
        p = self.pos + k
        return self.src[p] if p < len(self.src) else ""

    def eat(self, s: str) -> bool:
        if self.src.startswith(s, self.pos):
            self.pos += len(s)
            return True
        return False

    def fail(self, msg: str, pos: int | None = None) -> ParseError:
        return ParseError(msg, self.pos if pos is None else pos)

    def skip_verbose(self) -> None:
        if not self.flags.x:
            return
        while self.pos < len(self.src):
            ch = self.src[self.pos]
            if ch in " \t\n\r\f\v":
                self.pos += 1
            elif ch == "#":
                while self.pos < len(self.src) and self.src[self.pos] != "\n":
                    self.pos += 1
            else:
                break

    def parse_leading_flags(self) -> None:
        while self.src.startswith("(?", self.pos):
            j = self.pos + 2
            while j < len(self.src) and self.src[j] in "aiLmsux":
                j += 1
            if j == self.pos + 2 or j >= len(self.src) or self.src[j] != ")":
                return
            for ch in self.src[self.pos + 2:j]:
                if ch in "imsx":
                    setattr(self.flags, ch, True)
            self.icase = [self.flags.i]
            self.dotall = [self.flags.s]
            self.pos = j + 1

    def parse(self) -> Node:
        self.parse_leading_flags()
        root = self.alternation()
        if self.pos < len(self.src):
            raise self.fail("unbalanced parenthesis" if self.peek() == ")" else "unexpected text")
        return root

    def alternation(self) -> Node:
        start = self.pos
        branches = [self.sequence()]
        while self.peek() == "|":
            self.pos += 1
            branches.append(self.sequence())
        if len(branches) == 1:
            return branches[0]
        return self.node("alt", start, self.pos, items=branches)

    def sequence(self) -> Node:
        start = self.pos
        items: list[Node] = []
        while True:
            self.skip_verbose()
            if self.pos >= len(self.src) or self.peek() in "|)":
                break
            atom = self.atom()
            if atom is None:
                continue
            items.append(self.quantified(atom))
        if not items:
            return self.node("empty", start, start)
        if len(items) == 1:
            return items[0]
        return self.node("seq", start, items[-1].end, items=items)

    def quantified(self, atom: Node) -> Node:
        while True:
            self.skip_verbose()
            at = self.pos
            ch = self.peek()
            if ch == "*":
                lo, hi = 0, None
                self.pos += 1
            elif ch == "+":
                lo, hi = 1, None
                self.pos += 1
            elif ch == "?":
                lo, hi = 0, 1
                self.pos += 1
            elif ch == "{":
                rng = self.braces()
                if rng is None:
                    return atom
                lo, hi = rng
            else:
                return atom
            if atom.kind in ("assert", "look", "empty") or (
                    atom.kind == "repeat" and atom.end == at):
                raise self.fail("nothing to repeat" if atom.kind != "repeat"
                                else "multiple repeat", at)
            mode = "greedy"
            if self.peek() == "?":
                mode = "lazy"
                self.pos += 1
            elif self.peek() == "+":
                mode = "possessive"
                self.pos += 1
            atom = self.node("repeat", atom.start, self.pos, items=[atom], min=lo, max=hi,
                             mode=mode)

    def braces(self) -> tuple[int, int | None] | None:
        j = self.src.find("}", self.pos)
        if j < 0:
            return None
        body = self.src[self.pos + 1:j]
        lo_s, comma, hi_s = body.partition(",")
        if not (lo_s.isdigit() or (comma and lo_s == "")) or not (hi_s == "" or hi_s.isdigit()):
            return None
        if not comma and not lo_s:
            return None
        if not lo_s.isascii() or not hi_s.isascii():
            return None
        lo = int(lo_s) if lo_s else 0
        hi = (int(hi_s) if hi_s else None) if comma else lo
        if hi is not None and hi < lo:
            raise self.fail("min repeat greater than max repeat", self.pos + 1)
        if lo > MAX_REPEAT or (hi is not None and hi > MAX_REPEAT):
            raise self.fail("repeat count too large", self.pos + 1)
        self.pos = j + 1
        return lo, hi

    def char_node(self, cs: CharSet, start: int, merge: bool = True) -> Node:
        if self.icase[-1]:
            cs = cs.casefold()
        return self.node("char", start, self.pos, cs=cs, merge=merge)

    def atom(self) -> Node | None:
        start = self.pos
        ch = self.peek()
        if ch == "(":
            return self.group()
        if ch == "[":
            negated = self.peek(1) == "^"
            return self.char_node(self.char_class(), start, merge=not negated)
        if ch == ".":
            self.pos += 1
            return self.char_node(CharSet.any() if self.dotall[-1] else DOT, start, merge=False)
        if ch == "^":
            self.pos += 1
            return self.node("assert", start, self.pos, akind="mbol" if self.flags.m else "bol")
        if ch == "$":
            self.pos += 1
            return self.node("assert", start, self.pos, akind="meol" if self.flags.m else "eol")
        if ch == "\\":
            return self.escape()
        if ch in "*+?":
            raise self.fail("nothing to repeat")
        if ch == "{" and self.braces_at_atom():
            raise self.fail("nothing to repeat")
        self.pos += 1
        return self.char_node(CharSet.of(ch), start)

    def braces_at_atom(self) -> bool:
        save = self.pos
        try:
            return self.braces() is not None
        finally:
            self.pos = save

    def group(self) -> Node | None:
        start = self.pos
        self.pos += 1
        capture = True
        name: str | None = None
        kind = "group"
        behind = negate = False
        scoped: str | None = None
        if self.eat("?"):
            capture = False
            if self.eat(":"):
                pass
            elif self.eat("P<") or (self.peek() == "<" and self.peek(1) not in "=!"
                                    and self.eat("<")):
                end = self.src.find(">", self.pos)
                if end < 0:
                    raise self.fail("missing >, unterminated name")
                name = self.src[self.pos:end]
                if not name.isidentifier():
                    raise self.fail(f"bad character in group name {name!r}")
                if name in self.names:
                    raise self.fail(f"redefinition of group name {name!r}")
                self.pos = end + 1
                capture = True
            elif self.eat("P="):
                end = self.src.find(")", self.pos)
                if end < 0:
                    raise self.fail("missing ), unterminated name")
                ref = self.src[self.pos:end]
                if ref not in self.names:
                    raise self.fail(f"unknown group name {ref!r}")
                self.pos = end + 1
                return self.node("backref", start, self.pos, ref=self.names[ref])
            elif self.eat("#"):
                end = self.src.find(")", self.pos)
                if end < 0:
                    raise self.fail("missing ), unterminated comment")
                self.pos = end + 1
                return None
            elif self.eat("="):
                kind = "look"
            elif self.eat("!"):
                kind, negate = "look", True
            elif self.eat("<="):
                kind, behind = "look", True
            elif self.eat("<!"):
                kind, behind, negate = "look", True, True
            elif self.eat(">"):
                kind = "atomic"
            else:
                j = self.pos
                while j < len(self.src) and self.src[j] in "aiLmsux-":
                    j += 1
                if j < len(self.src) and self.src[j] == ":" and j > self.pos:
                    scoped = self.src[self.pos:j]
                    self.pos = j + 1
                elif j < len(self.src) and self.src[j] == ")" and j > self.pos:
                    raise self.fail("global flags not at the start of the expression")
                else:
                    raise self.fail("unknown extension ?" + self.peek())
        index = None
        if capture:
            self.groups += 1
            index = self.groups
            if name:
                self.names[name] = index
            self.open_groups.append(index)
        if scoped is not None:
            on, _, off = scoped.partition("-")
            self.icase.append(("i" in on) or (self.icase[-1] and "i" not in off))
            self.dotall.append(("s" in on) or (self.dotall[-1] and "s" not in off))
        body = self.alternation()
        if scoped is not None:
            self.icase.pop()
            self.dotall.pop()
        if not self.eat(")"):
            raise self.fail("missing ), unterminated subpattern", start)
        if capture:
            self.open_groups.pop()
        if kind == "look":
            return self.node("look", start, self.pos, items=[body], behind=behind, negate=negate)
        if kind == "atomic":
            return self.node("atomic", start, self.pos, items=[body])
        return self.node("group", start, self.pos, items=[body], index=index, name=name)

    def escape(self) -> Node:
        start = self.pos
        self.pos += 1
        ch = self.peek()
        if not ch:
            raise self.fail("bad escape (end of pattern)", start)
        if ch in CLASS_ESCAPES:
            self.pos += 1
            return self.char_node(CLASS_ESCAPES[ch], start)
        if ch in ASSERT_ESCAPES:
            self.pos += 1
            return self.node("assert", start, self.pos, akind=ASSERT_ESCAPES[ch])
        if ch.isdigit() and ch != "0":
            j = self.pos
            while j < len(self.src) and self.src[j].isdigit() and j - self.pos < 2:
                j += 1
            ref = int(self.src[self.pos:j])
            if ref > self.groups or ref in self.open_groups:
                raise self.fail(f"invalid group reference {ref}", start + 1)
            self.pos = j
            return self.node("backref", start, self.pos, ref=ref)
        if ch == "k" and self.peek(1) == "<":
            end = self.src.find(">", self.pos)
            name = self.src[self.pos + 2:end] if end > 0 else ""
            if name not in self.names:
                raise self.fail(f"unknown group name {name!r}", start)
            self.pos = end + 1
            return self.node("backref", start, self.pos, ref=self.names[name])
        return self.char_node(CharSet.of(self.escaped_char(start)), start)

    def escaped_char(self, start: int) -> str:
        ch = self.peek()
        self.pos += 1
        if ch in ESCAPES:
            return ESCAPES[ch]
        if ch in "xuU":
            width = {"x": 2, "u": 4, "U": 8}[ch]
            digits = self.src[self.pos:self.pos + width]
            if len(digits) != width or any(c not in "0123456789abcdefABCDEF" for c in digits):
                raise self.fail(f"incomplete escape \\{ch}{digits}", start)
            self.pos += width
            cp = int(digits, 16)
            if cp > 0x10FFFF:
                raise self.fail("bad escape", start)
            return chr(cp)
        if ch.isalnum():
            raise self.fail(f"bad escape \\{ch}", start)
        return ch

    def char_class(self) -> CharSet:
        start = self.pos
        self.pos += 1
        negate = self.eat("^")
        acc = CharSet()
        first = True
        while True:
            ch = self.peek()
            if not ch:
                raise self.fail("unterminated character set", start)
            if ch == "]" and not first:
                self.pos += 1
                break
            first = False
            lo = self.class_atom()
            if isinstance(lo, CharSet):
                acc = acc.union(lo)
                continue
            if self.peek() == "-" and self.peek(1) not in ("]", ""):
                save = self.pos
                self.pos += 1
                hi = self.class_atom()
                if isinstance(hi, CharSet):
                    raise self.fail("bad character range", save - 1)
                if ord(hi) < ord(lo):
                    raise self.fail(f"bad character range {lo}-{hi}", save - 1)
                acc = acc.union(CharSet([(ord(lo), ord(hi))]))
            else:
                acc = acc.union(CharSet.of(lo))
        if self.icase[-1]:  # case-close before negating: (?i)[^a] rejects "A" too
            acc = acc.casefold()
        return acc.negate() if negate else acc

    def class_atom(self) -> str | CharSet:
        ch = self.peek()
        if ch != "\\":
            self.pos += 1
            return ch
        start = self.pos
        self.pos += 1
        esc = self.peek()
        if esc in CLASS_ESCAPES:
            self.pos += 1
            return CLASS_ESCAPES[esc]
        if esc == "b":
            self.pos += 1
            return "\b"
        return self.escaped_char(start)


def parse(source: str, flags: str | Flags = "") -> Regex:
    """Parse ``source`` with optional flags ("i", "s", "m", "x"); raise ParseError if invalid."""
    f = Flags.parse(flags) if isinstance(flags, str) else Flags(flags.i, flags.s, flags.m, flags.x)
    p = _Parser(source, f)
    root = p.parse()
    return Regex(source, root, p.flags, p.groups, p.names, p.nodes)
