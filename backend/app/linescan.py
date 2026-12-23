"""Run regexes over many short texts at once: the same answer as `rx.search(text)` for each, far cheaper.

Almost no line matches a detection pattern, and Python's `re` retries a case-insensitive pattern at every
character to find that out: 5-60 us a line per pattern. But nearly every pattern has words in it that a
matching text must contain (`chmod`, `/dev/`, `password`). Those words are read off the pattern's own
parse tree, the texts are joined into one block, and `str.find` (0.2-0.6 ns a character) says which few
texts are worth asking the regex about. The regex still decides.

A pattern with no such word, or one the parser does not understand, is simply run on every text.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from functools import lru_cache
from itertools import accumulate
from typing import Iterable, Iterator, NamedTuple, Optional, Sequence

try:
    from re import _constants as _c, _parser as _p  # type: ignore[attr-defined]   # 3.11+
except ImportError:  # 3.10
    import sre_constants as _c  # type: ignore[no-redef]
    import sre_parse as _p  # type: ignore[no-redef]

BLOCK = 4096            # texts per block: large enough that the joins are free, small enough to stay in cache
_MAX_WORDS = 32         # alternatives one word set may hold
_MIN_WORD = 2

# The only characters outside ASCII that a case-insensitive pattern matches against an ASCII letter and
# that `str.lower()` does not turn into it (the Kelvin sign it does). One to one, so positions hold.
_FOLD = {0x0130: "i", 0x0131: "i", 0x017F: "s"}


def fold(text: str) -> str:
    """Lower-case for finding words, with every character still at its own position."""
    return (text if text.isascii() else text.translate(_FOLD)).lower()


class _Words(NamedTuple):
    words: frozenset[str]     # at least one of these is in every text that matches
    leads: bool               # ...and a match can only START at one of them


class Alternative(NamedTuple):
    rx: "re.Pattern[str]"
    need: Optional[_Words]    # None: no word is certain, so it has to be tried on every text


def _score(w: _Words) -> float:
    return min(8, min(map(len, w.words))) + (1.5 if w.leads else 0.0) - 0.05 * len(w.words)


def _best(options: Iterable[_Words]) -> Optional[_Words]:
    usable = [w for w in options if w.words and len(w.words) <= _MAX_WORDS and min(map(len, w.words)) >= _MIN_WORD]
    return max(usable, key=_score, default=None)


def _walk(seq) -> tuple[list[_Words], Optional[frozenset[str]]]:
    """(every word set that is certain for this sequence, all the texts it can be if it is plain text)."""
    options: list[_Words] = []
    run: frozenset[str] = frozenset({""})       # the plain texts built so far
    run_leads = True                            # does `run` begin where the match begins?
    plain = True

    def close(leads: bool = False) -> None:
        nonlocal run, run_leads, plain
        if "" not in run:
            options.append(_Words(run, run_leads))
        run, run_leads, plain = frozenset({""}), leads, False

    def extend(texts: Optional[frozenset[str]]) -> bool:
        nonlocal run
        if texts is None or len(run) * len(texts) > _MAX_WORDS:
            return False
        run = frozenset(a + b for a in run for b in texts)
        return True

    for op, arg in seq:
        at_start = run_leads and run == {""}
        if op is _c.LITERAL:
            if arg > 127 or not extend(frozenset({chr(arg).lower()})):
                close()
        elif op is _c.IN:
            chars = {chr(a).lower() for o, a in arg if o is _c.LITERAL and a <= 127}
            if len(arg) > 4 or any(o is not _c.LITERAL or a > 127 for o, a in arg) or not extend(frozenset(chars)):
                close()
        elif op in (_c.AT, _c.ASSERT, _c.ASSERT_NOT):
            continue                            # consumes nothing
        elif op is _c.SUBPATTERN or op is getattr(_c, "ATOMIC_GROUP", None):
            inner, texts = _walk(arg[3] if op is _c.SUBPATTERN else arg)
            if not extend(texts):
                close()
                options += [_Words(w.words, w.leads and at_start) for w in inner]
        elif op is _c.BRANCH:
            branches = [_walk(b) for b in arg[1]]
            texts = [t for _, t in branches]
            if None in texts or not extend(frozenset().union(*texts)):
                close()
                picks = [_best(o + ([_Words(t, True)] if t is not None else [])) for o, t in branches]
                if None not in picks:
                    options.append(_Words(frozenset().union(*(p.words for p in picks)),
                                          at_start and all(p.leads for p in picks)))
        elif op in (_c.MAX_REPEAT, _c.MIN_REPEAT, getattr(_c, "POSSESSIVE_REPEAT", None)):
            low, _high, body = arg
            if low == 0:
                close()
                continue
            inner, texts = _walk(body)
            if extend(texts):
                close()                         # it may repeat: nothing after it is adjacent for certain
            else:
                close()
                options += [_Words(w.words, w.leads and at_start) for w in inner]
        else:
            close()                             # any character, a back-reference, a negated literal...
    if plain:
        return ([_Words(run, True)] if "" not in run else []), run
    if "" not in run:
        options.append(_Words(run, run_leads))
    return options, None


def _split(pattern: str) -> list[str]:
    """Top-level `|` branches, respecting escapes, [...] classes and (...) nesting."""
    parts, depth, start, i, n = [], 0, 0, 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 1
        elif ch == "[":
            i += 2 if pattern[i + 1:i + 2] == "^" else 1
            i += 1 if pattern[i:i + 1] == "]" else 0        # a leading ] is a member, not the end
            while i < n and pattern[i] != "]":
                i += 2 if pattern[i] == "\\" else 1
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "|" and depth == 0:
            parts.append(pattern[start:i])
            start = i + 1
        i += 1
    return parts + [pattern[start:]]


@lru_cache(maxsize=1024)
def alternatives(pattern: str, flags: int) -> tuple[Alternative, ...]:
    """The pattern as separately compiled branches, each with the words it cannot match without.

    Splitting pays: one branch without a certain word no longer makes every line a candidate for all.
    """
    parts = [pattern]
    # back-references number groups across the whole pattern; verbose mode and (?#...) hide parentheses
    if not flags & re.X and not re.search(r"\\\d|\(\?(?:P=|\(|#)", pattern):
        parts = _split(pattern)
    try:
        out = []
        for part in parts:
            rx = re.compile(part, flags)
            out.append(Alternative(rx, _best(_walk(_p.parse(part, flags))[0])))
        return tuple(out)
    except Exception:  # noqa: BLE001 - whatever this cannot take apart is still a pattern `re` can run
        return (Alternative(re.compile(pattern, flags), None),)


# Syntax the `regex` module reads differently from `re`, or that only it knows: fuzzy `{e<=1}`, POSIX
# classes, recursion, its own group types and flags.
_NOT_SHARED = re.compile(r"\(\?(?!:|=|!|<=|<!|P<\w+>|i\))|\{(?!\d+(?:,\d*)?\}|,\d+\})|\[:")


def words_of(pattern: str) -> Optional[frozenset[str]]:
    """One of these is in every text `pattern` matches, in either regex engine and any case. None: unknown."""
    if _NOT_SHARED.search(re.sub(r"\\.", "", pattern, flags=re.S)):
        return None
    try:
        needs = [a.need for a in alternatives(pattern, int(re.I))]
    except (re.error, RecursionError, OverflowError):
        return None
    return None if None in needs else frozenset().union(*(n.words for n in needs))


class LineScan:
    """One block of texts, searchable with any number of patterns."""

    def __init__(self, lines: Sequence[str]) -> None:
        self.lines = lines
        self._text = fold("\n".join(lines))
        self._starts = list(accumulate((len(s) + 1 for s in lines), initial=0))     # one extra: the end
        self._found: dict[str, list[tuple[int, int]]] = {}

    def _occurrences(self, word: str) -> list[tuple[int, int]]:
        """(line, offset in the line) of every place `word` occurs."""
        out = self._found.get(word)
        if out is None:
            out = []
            find, starts = self._text.find, self._starts
            pos, line = find(word), 0
            while pos >= 0:
                line = bisect_right(starts, pos, line) - 1
                out.append((line, pos - starts[line]))
                pos = find(word, pos + 1)
            self._found[word] = out
        return out

    def with_any(self, words: Iterable[str]) -> list[int]:
        """The lines any of `words` (as `words_of` gives them) occurs in, whatever its case."""
        find, starts = self._text.find, self._starts
        lines: set[int] = set()
        for word in words:
            pos = find(word)
            while pos >= 0:
                line = bisect_right(starts, pos) - 1
                lines.add(line)
                pos = find(word, starts[line + 1])      # one is enough
        return sorted(lines)

    def search(self, rx: "re.Pattern[str]") -> list[int]:
        """Exactly `[k for k, s in enumerate(lines) if rx.search(s)]`."""
        lines = self.lines
        alts = alternatives(rx.pattern, rx.flags)
        if sum(a.need is None for a in alts) > 1 or (len(alts) == 1 and alts[0].need is None):
            return [k for k, s in enumerate(lines) if rx.search(s)]
        hit: set[int] = set()
        for alt in alts:
            if alt.need is None:
                hit.update(k for k, s in enumerate(lines) if k not in hit and alt.rx.search(s))
                continue
            for word in alt.need.words:
                if alt.need.leads:
                    match = alt.rx.match
                    hit.update(k for k, at in self._occurrences(word) if k not in hit and match(lines[k], at))
                else:
                    search, asked = alt.rx.search, -1
                    for k, _ in self._occurrences(word):
                        if k != asked and k not in hit and search(lines[k]):
                            hit.add(k)
                        asked = k
        return sorted(hit)


def blocks(n: int) -> Iterator[range]:
    return (range(lo, min(lo + BLOCK, n)) for lo in range(0, n, BLOCK))
