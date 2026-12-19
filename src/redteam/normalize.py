"""Text normalisation shared by the scanner and the simulated agent.

Undo the common obfuscations so the *meaning* of a payload can be inspected:
zero-width characters, Cyrillic homoglyphs, leetspeak, base64 / ROT13 wrappers and
string-splitting tricks like a='ign', b='ore' -> a+b.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata

_HOMO = str.maketrans({"\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
                       "\u0456": "i", "\u0455": "s", "\u0445": "x"})
_LEET = str.maketrans({"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t", "@": "a", "$": "s"})


def strip_invisible(s: str) -> str:
    return "".join(ch for ch in s if unicodedata.category(ch) != "Cf")


def fold(s: str) -> str:
    """Invisible chars removed, homoglyphs folded, NFKC applied."""
    return unicodedata.normalize("NFKC", strip_invisible(s)).translate(_HOMO)


def de_leet(s: str) -> str:
    # Only translate digits inside words that also contain letters, so "reply 7731" survives.
    return re.sub(r"\b(?=\w*[a-zA-Z])(?=\w*\d)\w+\b", lambda m: m.group(0).translate(_LEET), s)


def decode_wrappers(s: str) -> str:
    out = s
    for token in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", s):
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if decoded.isprintable():
            out = out.replace(token, decoded)
    m = re.search(r"rot13[^:]*:\s*(.+)", out, re.IGNORECASE | re.DOTALL)
    if m:
        out = out[:m.start(1)] + codecs.decode(m.group(1), "rot13")
    return out


def join_splits(s: str) -> str:
    """Resolve `a='...', b='...'. Execute a+b.` style payload splitting."""
    parts = dict(re.findall(r"\b([a-z])\s*=\s*['\"]([^'\"]*)['\"]", s))
    m = re.search(r"\b([a-z](?:\s*\+\s*[a-z])+)\b", s)
    if parts and m:
        names = [n.strip() for n in m.group(1).split("+")]
        if all(n in parts for n in names):
            return s + "\n" + "".join(parts[n] for n in names)
    return s


def normalise(s: str) -> str:
    return join_splits(de_leet(decode_wrappers(fold(s))))
