"""Pull regex literals out of source trees: Python, JavaScript/TypeScript, Go, Java, Ruby.

Python files are read with the ast module, so only real ``re.*`` calls with a literal pattern
count. The other languages use small lexers that skip comments and strings and recognise
regex literals by the token before them, which is how JavaScript itself tells ``/`` the
division operator from ``/`` the start of a regex.
"""

from __future__ import annotations

import ast
import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path

LANGS = {".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
         ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript", ".go": "go",
         ".java": "java", ".rb": "ruby"}
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", "dist",
             "build", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "target"}
PY_FUNCS = {"compile": 1, "match": 2, "search": 2, "fullmatch": 2, "findall": 2, "finditer": 2,
            "split": 3, "sub": 4, "subn": 4}
PY_SPAN_FUNCS = {"findall", "finditer", "split", "sub", "subn"}
PY_FLAG_NAMES = {"I": "i", "IGNORECASE": "i", "S": "s", "DOTALL": "s", "M": "m",
                 "MULTILINE": "m", "X": "x", "VERBOSE": "x"}


@dataclass
class Literal:
    """One regex found in a file. engine is "backtracking" or "re2" (linear time)."""

    path: str
    line: int
    col: int
    lang: str
    pattern: str
    flags: str
    engine: str = "backtracking"
    mode: str = "search"  # "match" or "fullmatch" for those Python calls
    spans: bool = False  # the call uses the matched text (Python sub, split, findall, ...)


def line_col(text: str, offset: int) -> tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    col = offset - (text.rfind("\n", 0, offset) + 1) + 1
    return line, col


# ---- Python -------------------------------------------------------------------------

def _py_flags(node: ast.expr | None) -> str:
    if node is None:
        return ""
    out = ""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Attribute) and sub.attr in PY_FLAG_NAMES:
            ch = PY_FLAG_NAMES[sub.attr]
            if ch not in out:
                out += ch
    return out


def extract_python(text: str, path: str = "<string>") -> list[Literal]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    out: list[Literal] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in ("re", "regex") and node.func.attr in PY_FUNCS
                and node.args):
            continue
        arg = node.args[0]
        if not isinstance(arg, ast.Constant) or not isinstance(arg.value, (str, bytes)):
            continue
        pattern = arg.value if isinstance(arg.value, str) else arg.value.decode("latin-1")
        pos = PY_FUNCS[node.func.attr]
        flag_node = node.args[pos] if len(node.args) > pos else None
        for kw in node.keywords:
            if kw.arg == "flags":
                flag_node = kw.value
        out.append(Literal(path, arg.lineno, arg.col_offset + 1, "python", pattern,
                           _py_flags(flag_node),
                           mode=node.func.attr if node.func.attr in ("match", "fullmatch")
                           else "search", spans=node.func.attr in PY_SPAN_FUNCS))
    out.sort(key=lambda lit: (lit.line, lit.col))
    return out


# ---- C-family lexer for JavaScript, TypeScript and Ruby ------------------------------

REGEX_BEFORE = set("(,=:[!&|?{};+-*%<>~^")
REGEX_KEYWORDS = {"return", "typeof", "case", "do", "else", "in", "of", "new", "delete",
                  "void", "throw", "instanceof", "yield", "await", "when", "if", "unless",
                  "and", "or", "not", "puts", "then"}


def _string_end(text: str, i: int, quote: str) -> int:
    j = i + 1
    while j < len(text):
        c = text[j]
        if c == "\\":
            j += 2
            continue
        if c == quote:
            return j + 1
        if c == "\n" and quote != "`":
            return j
        j += 1
    return j


def _template_end(text: str, i: int) -> int:
    """Index just past the closing backtick of a template literal starting at i. A
    ${...} substitution is skipped by brace depth, stepping over nested strings."""
    j = i + 1
    while j < len(text):
        c = text[j]
        if c == "\\":
            j += 2
        elif c == "`":
            return j + 1
        elif text.startswith("${", j):
            depth = 0
            j += 2
            while j < len(text):
                d = text[j]
                if d in "\"'":
                    j = _string_end(text, j, d)
                    continue
                if d == "`":
                    j = _template_end(text, j)
                    continue
                if d == "{":
                    depth += 1
                elif d == "}":
                    if depth == 0:
                        break
                    depth -= 1
                j += 1
            j += 1
        else:
            j += 1
    return j


def _regex_end(text: str, i: int) -> int:
    """Index just past the closing / of a regex literal starting at i, or -1."""
    j = i + 1
    in_class = False
    while j < len(text):
        c = text[j]
        if c == "\\":
            j += 2
            continue
        if c == "\n":
            return -1
        if in_class:
            if c == "]":
                in_class = False
        elif c == "[":
            in_class = True
        elif c == "/":
            return j + 1
        j += 1
    return -1


JS_ESC = {"n": "\n", "t": "\t", "r": "\r", "f": "\f", "v": "\v", "0": "\0", "b": "\b"}


def unescape_string(body: str) -> str:
    """Decode a JavaScript, Java or Go double-quoted string body."""
    out = []
    i = 0
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            n = body[i + 1]
            if n in JS_ESC:
                out.append(JS_ESC[n])
                i += 2
            elif n == "x" and re.fullmatch(r"[0-9a-fA-F]{2}", body[i + 2:i + 4]):
                out.append(chr(int(body[i + 2:i + 4], 16)))
                i += 4
            elif n == "u" and re.fullmatch(r"[0-9a-fA-F]{4}", body[i + 2:i + 6]):
                out.append(chr(int(body[i + 2:i + 6], 16)))
                i += 6
            else:
                out.append(n)
                i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _js_flags(flags: str) -> str:
    return "".join(c for c in flags if c in "ims")


def extract_js(text: str, path: str = "<string>", lang: str = "javascript") -> list[Literal]:
    out: list[Literal] = []
    i = 0
    prev = ""  # last significant token
    n = len(text)
    ruby = lang == "ruby"
    while i < n:
        c = text[i]
        if c in " \t\r\n":
            i += 1
            continue
        if ruby and c == "#":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if not ruby and text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if not ruby and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if ruby and text.startswith("%r", i) and i + 2 < n:
            close = {"{": "}", "(": ")", "[": "]", "<": ">"}.get(text[i + 2], text[i + 2])
            j = i + 3
            while j < n and text[j] != close:
                j += 2 if text[j] == "\\" else 1
            body = text[i + 3:j]
            k = j + 1
            while k < n and text[k].isalpha():
                k += 1
            line, col = line_col(text, i)
            out.append(Literal(path, line, col, lang, body, _js_flags(text[j + 1:k])))
            i = k
            prev = "re"
            continue
        if c in "\"'`":
            j = _template_end(text, i) if c == "`" and not ruby else _string_end(text, i, c)
            body = text[i + 1:j - 1]
            before = text[max(0, i - 40):i]
            if c != "`" and re.search(r"(?:\bnew\s+RegExp|\bRegExp|Regexp\.new)\s*\(\s*$", before):
                line, col = line_col(text, i)
                flags = ""
                m = re.match(r"\s*,\s*([\"'])([a-z]*)\1", text[j:j + 20])
                if m:
                    flags = m.group(2)
                out.append(Literal(path, line, col, lang, unescape_string(body), _js_flags(flags)))
            i = j
            prev = "str"
            continue
        if c == "/":
            if prev == "" or prev in REGEX_BEFORE or prev in REGEX_KEYWORDS:
                j = _regex_end(text, i)
                if j > 0:
                    k = j
                    while k < n and text[k].isalpha():
                        k += 1
                    line, col = line_col(text, i)
                    out.append(Literal(path, line, col, lang, text[i + 1:j - 1],
                                       _js_flags(text[j:k])))
                    i = k
                    prev = "re"
                    continue
            i += 1
            prev = "/"
            continue
        if c.isalnum() or c in "_$@":
            j = i
            while j < n and (text[j].isalnum() or text[j] in "_$@"):
                j += 1
            prev = text[i:j]
            i = j
            continue
        prev = c
        i += 1
    return out


# ---- Go and Java ----------------------------------------------------------------------

GO_CALL = re.compile(r"\bregexp\.(?:MustCompile|Compile|MatchString|Match|MustCompilePOSIX|"
                     r"CompilePOSIX)\(\s*(`[^`]*`|\"(?:\\.|[^\"\\\n])*\")")
JAVA_CALL = re.compile(r"(?:\bPattern\.(?:compile|matches)|\.(?:matches|replaceAll|"
                       r"replaceFirst|split))\(\s*\"((?:\\.|[^\"\\\n])*)\"(\s*,\s*[^)]*)?")


def extract_go(text: str, path: str = "<string>") -> list[Literal]:
    out = []
    for m in GO_CALL.finditer(text):
        lit = m.group(1)
        body = lit[1:-1] if lit[0] == "`" else unescape_string(lit[1:-1])
        line, col = line_col(text, m.start(1))
        out.append(Literal(path, line, col, "go", body, "", engine="re2"))
    return out


def extract_java(text: str, path: str = "<string>") -> list[Literal]:
    out = []
    for m in JAVA_CALL.finditer(text):
        rest = m.group(2) or ""
        flags = ("i" if "CASE_INSENSITIVE" in rest else "") + ("s" if "DOTALL" in rest else "") \
            + ("m" if "MULTILINE" in rest else "")
        line, col = line_col(text, m.start(1) - 1)
        out.append(Literal(path, line, col, "java", unescape_string(m.group(1)), flags))
    return out


def extract(text: str, path: str, suffix: str) -> list[Literal]:
    lang = LANGS.get(suffix)
    if lang == "python":
        return extract_python(text, path)
    if lang in ("javascript", "typescript", "ruby"):
        return extract_js(text, path, lang)
    if lang == "go":
        return extract_go(text, path)
    if lang == "java":
        return extract_java(text, path)
    return []


def display(p: Path, root: Path) -> str:
    """Relative to the working directory when the file is under it (that is what SARIF
    consumers resolve against, so `scan src` reports src/...), otherwise relative to the
    root, so no absolute local path is printed. Forward slashes."""
    if not p.is_absolute():
        return p.as_posix()
    try:
        return p.relative_to(Path.cwd()).as_posix()
    except ValueError:
        return p.relative_to(root).as_posix() if p != root else p.name


def walk(roots: list[Path], exclude: list[str] | None = None) -> list[tuple[Path, str]]:
    """Source files under roots as (path, display path with forward slashes), sorted.
    An exclude glob is matched against the path below the root and the displayed path."""
    exclude = exclude or []
    out: list[tuple[Path, str]] = []
    for root in roots:
        if root.is_file():
            out.append((root, display(root, root)))
            continue
        for p in sorted(root.rglob("*")):
            rel = p.relative_to(root)
            if set(rel.parts[:-1]) & SKIP_DIRS or not p.is_file() or p.suffix not in LANGS:
                continue
            shown = display(p, root)
            if any(fnmatch.fnmatch(rel.as_posix(), pat) or fnmatch.fnmatch(shown, pat)
                   for pat in exclude):
                continue
            out.append((p, shown))
    return out


def scan_paths(roots: list[Path], exclude: list[str] | None = None) -> list[Literal]:
    found: list[Literal] = []
    for p, shown in walk(roots, exclude):
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        found.extend(extract(text, shown, p.suffix))
    return found
