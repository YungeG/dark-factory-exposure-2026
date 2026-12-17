"""Comparable, hashable identities for the four Stage 2 version grammars."""
import re
from functools import lru_cache

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
CORE = rf"({NUMBER})\.({NUMBER})\.({NUMBER})"
IDENTIFIERS = r"[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*"
PLAIN = re.compile(CORE)
WREN = re.compile(rf"{CORE}(?:-({IDENTIFIERS}))?(?:\+{IDENTIFIERS})?")
HERON = re.compile(rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})(?:(a|b|rc|\.post|\.dev)({NUMBER}))?")
CRANE = re.compile(rf"(?:({NUMBER}):)?([0-9][a-zA-Z0-9.+~]*)(?:-([a-zA-Z0-9.+~]+))?")
SUFFIX = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}
NON_DIGIT = re.compile(r"[^0-9]*")
DIGITS = re.compile(r"[0-9]*")
SPECIAL = {"~": 0, ".": 200, "+": 201}


def crane_part(text):
    pairs = []
    pos = 0
    while pos < len(text):
        letters = NON_DIGIT.match(text, pos)
        number = DIGITS.match(text, letters.end())
        if len(number[0]) > 9:
            raise ValueError("Crane digit run exceeds nine digits")
        # The explicit end-of-run symbol falls between tilde and every letter.
        symbols = tuple(SPECIAL.get(c, ord(c)) for c in letters[0]) + (1,)
        pairs.append((symbols, int(number[0] or 0)))
        pos = number.end()
    pairs.append(((1,), 0))
    return tuple(pairs)


@lru_cache(maxsize=32768)
def version_key(ecosystem, text):
    if ecosystem == "plain":
        m = PLAIN.fullmatch(text)
        if m:
            a, b, c = map(int, m.groups())
            return (a * 10**9 + b) * 10**9 + c
    elif ecosystem == "wren":
        m = WREN.fullmatch(text)
        if m:
            core = tuple(map(int, m.group(1, 2, 3)))
            pre = m[4]
            ids = []
            for item in pre.split(".") if pre else ():
                if item.isdigit():
                    if not re.fullmatch(NUMBER, item):
                        raise ValueError("Invalid numeric prerelease identifier")
                    ids.append((1, int(item)))
                else:
                    ids.append((0, item))
            return core, pre is None, tuple(ids)
    elif ecosystem == "heron":
        m = HERON.fullmatch(text)
        if m:
            release = tuple(map(int, m[2].split(".")))
            return int(m[1] or 0), release + (0,) * (5 - len(release)), SUFFIX[m[3]], int(m[4] or 0)
    elif ecosystem == "crane":
        m = CRANE.fullmatch(text)
        if m:
            return int(m[1] or 0), crane_part(m[2]), crane_part(m[3] or "0")
    raise ValueError("Invalid version")
