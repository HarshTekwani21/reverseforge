"""Shannon entropy and printable-strings extraction for arbitrary bytes.

Entropy near 8 bits/byte means the bytes are close to uniformly random
(typical of compressed or encrypted data); entropy near 0 means the data
is highly repetitive.  Strings extraction is the classic first step in
binary triage: compilers leave symbol names, paths and messages behind.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

_ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def shannon_entropy(data: bytes) -> float:
    """Return the Shannon entropy of *data* in bits per byte (0.0--8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    result = -sum((c / n) * math.log2(c / n) for c in counts.values())
    return result if result else 0.0  # also normalises -0.0


def describe_entropy(value: float) -> str:
    """A one-phrase interpretation of an entropy value."""
    if value < 1.0:
        return "very low (highly repetitive)"
    if value < 4.5:
        return "low (structured / text-like)"
    if value < 7.0:
        return "moderate"
    if value < 7.8:
        return "high (compressed or packed data is possible)"
    return "very high (random / encrypted-like)"


@dataclass
class FoundString:
    offset: int
    text: str
    encoding: str  # "ascii" or "utf16le"


def strings_with_offsets(data: bytes, min_len: int = 4) -> list[FoundString]:
    """Extract printable ASCII and UTF-16LE strings, ordered by offset.

    ``min_len`` is the minimum number of *characters* (for UTF-16LE each
    character is two bytes: the printable byte plus a NUL).
    """
    if min_len < 1:
        raise ValueError("min_len must be >= 1")
    found: list[FoundString] = []

    ascii_pat = rb"[\x20-\x7e]{%d,}" % min_len
    for match in re.finditer(ascii_pat, data):
        found.append(
            FoundString(match.start(), match.group().decode("ascii"), "ascii")
        )

    utf16_pat = rb"(?:[\x20-\x7e]\x00){%d,}" % min_len
    for match in re.finditer(utf16_pat, data):
        text = match.group().decode("utf-16le")
        found.append(FoundString(match.start(), text, "utf16le"))

    found.sort(key=lambda item: item.offset)
    return found


def extract_strings(data: bytes, min_len: int = 4) -> list[str]:
    """Return just the string texts from :func:`strings_with_offsets`."""
    return [item.text for item in strings_with_offsets(data, min_len=min_len)]
