"""Character sets as sorted, disjoint, inclusive code point ranges.

Every edge in the NFA carries one of these. Ambiguity checks need intersection and
emptiness; attack synthesis needs a readable representative character from a set.
"""

from __future__ import annotations

from string import ascii_lowercase, ascii_uppercase, digits

MAX_CP = 0x10FFFF

# Representatives are picked in this order so attack strings stay printable and stable.
PREFERRED = (
    ascii_lowercase + digits + ascii_uppercase + " _-.,:;!?@#$%&*+=/\\|~^'\"`()[]{}<>\t\n\r"
)
# Orders for alternative witnesses: punctuation first, digits first, letters last.
ORDERS = (
    PREFERRED,
    "!.,;:-_ @#$%&*+=/\\|~^'\"`()[]{}<>?" + digits + ascii_lowercase + ascii_uppercase
    + "\t\n\r",
    digits + " " + ascii_lowercase + ascii_uppercase + "_-.,:;!?@#$%&*+=/\\|~^'\"`()[]{}<>\t\n\r",
)


class CharSet:
    """An immutable set of code points stored as merged (lo, hi) ranges."""

    __slots__ = ("ranges",)

    def __init__(self, ranges: list[tuple[int, int]] | tuple[tuple[int, int], ...] = ()) -> None:
        self.ranges: tuple[tuple[int, int], ...] = _normalize(list(ranges))

    @classmethod
    def of(cls, chars: str) -> CharSet:
        return cls([(ord(c), ord(c)) for c in chars])

    @classmethod
    def range(cls, lo: str, hi: str) -> CharSet:
        return cls([(ord(lo), ord(hi))])

    @classmethod
    def any(cls) -> CharSet:
        return cls([(0, MAX_CP)])

    def __eq__(self, other: object) -> bool:
        return isinstance(other, CharSet) and self.ranges == other.ranges

    def __hash__(self) -> int:
        return len(self.ranges)

    def __repr__(self) -> str:
        return f"CharSet({self.describe()})"

    def empty(self) -> bool:
        return not self.ranges

    def contains(self, ch: str) -> bool:
        cp = ord(ch)
        return any(lo <= cp <= hi for lo, hi in self.ranges)

    def size(self) -> int:
        return sum(hi - lo + 1 for lo, hi in self.ranges)

    def union(self, other: CharSet) -> CharSet:
        return CharSet(self.ranges + other.ranges)

    def intersect(self, other: CharSet) -> CharSet:
        out: list[tuple[int, int]] = []
        i = j = 0
        a, b = self.ranges, other.ranges
        while i < len(a) and j < len(b):
            lo, hi = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
            if lo <= hi:
                out.append((lo, hi))
            if a[i][1] < b[j][1]:
                i += 1
            else:
                j += 1
        return CharSet(out)

    def negate(self) -> CharSet:
        out: list[tuple[int, int]] = []
        nxt = 0
        for lo, hi in self.ranges:
            if lo > nxt:
                out.append((nxt, lo - 1))
            nxt = hi + 1
        if nxt <= MAX_CP:
            out.append((nxt, MAX_CP))
        return CharSet(out)

    def overlaps(self, other: CharSet) -> bool:
        return not self.intersect(other).empty()

    def pick(self, order: int = 0) -> str:
        """A deterministic, printable-when-possible member of the set."""
        for ch in ORDERS[order % len(ORDERS)]:
            if self.contains(ch):
                return ch
        for lo, _hi in self.ranges:
            if lo >= 0x20:
                return chr(lo)
        return chr(self.ranges[0][0])

    def casefold(self) -> CharSet:
        """Close the set under ASCII case swapping (what the i flag does for ASCII)."""
        extra: list[tuple[int, int]] = []
        for lo, hi in self.ranges:
            for a, b, delta in ((65, 90, 32), (97, 122, -32)):
                s, e = max(lo, a), min(hi, b)
                if s <= e:
                    extra.append((s + delta, e + delta))
        return CharSet(self.ranges + tuple(extra))

    def describe(self) -> str:
        """Regex-style source for the set: a shorthand when one fits, else a bracket class."""
        for name, cs in NAMED.items():
            if self == cs:
                return name
        if len(self.ranges) == 1 and self.ranges[0][0] == self.ranges[0][1]:
            return escape_char(chr(self.ranges[0][0]), in_class=False)
        neg = self.negate()
        if neg.size() < self.size():
            return "[^" + _class_body(neg) + "]"
        return "[" + _class_body(self) + "]"


def _normalize(ranges: list[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    ranges.sort()
    out: list[tuple[int, int]] = []
    for lo, hi in ranges:
        if out and lo <= out[-1][1] + 1:
            if hi > out[-1][1]:
                out[-1] = (out[-1][0], hi)
        else:
            out.append((lo, hi))
    return tuple(out)


SPECIAL = set("\\^$.|?*+()[]{}")
CLASS_SPECIAL = set("\\]^-[")
CONTROL = {"\n": "\\n", "\t": "\\t", "\r": "\\r", "\f": "\\f", "\v": "\\v"}


def escape_char(ch: str, in_class: bool) -> str:
    if ch in CONTROL:
        return CONTROL[ch]
    if (in_class and ch in CLASS_SPECIAL) or (not in_class and ch in SPECIAL):
        return "\\" + ch
    cp = ord(ch)
    if cp < 0x20 or cp == 0x7F:
        return f"\\x{cp:02x}"
    if cp > 0xFFFF:
        return f"\\U{cp:08x}"
    if cp > 0x7E:
        return f"\\u{cp:04x}"
    return ch


def _class_body(cs: CharSet) -> str:
    parts = []
    for lo, hi in cs.ranges:
        a = escape_char(chr(lo), in_class=True)
        if lo == hi:
            parts.append(a)
        elif hi == lo + 1:
            parts.append(a + escape_char(chr(hi), in_class=True))
        else:
            parts.append(a + "-" + escape_char(chr(hi), in_class=True))
    return "".join(parts)


DIGIT = CharSet.range("0", "9")
WORD = CharSet([(48, 57), (65, 90), (95, 95), (97, 122)])
SPACE = CharSet.of(" \t\n\r\f\v")
NEWLINE = CharSet.of("\n")
DOT = NEWLINE.negate()
NAMED = {
    "\\d": DIGIT,
    "\\D": DIGIT.negate(),
    "\\w": WORD,
    "\\W": WORD.negate(),
    "\\s": SPACE,
    "\\S": SPACE.negate(),
    ".": DOT,
    "[\\s\\S]": CharSet.any(),
}
