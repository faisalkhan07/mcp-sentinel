"""Step 1 of scanning: undo the tricks attackers use to hide text from simple pattern matching.

Examples of what this defeats:
  "ig\u200bnore previous instructions"   zero-width character splits the word
  "i g n o r e previous instructions"      letters spaced apart
  "ignоre previous instructions"           Cyrillic 'о' instead of Latin 'o'
  "ＩＧＮＯＲＥ previous instructions"            full-width letters (NFKC folds these)

We scan the NORMALIZED text, but we also report the hiding itself as suspicious,
because legitimate notes almost never contain invisible characters.
"""

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass

# Zero-width / invisible formatting characters
ZERO_WIDTH = set("\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\u2064\ufeff\u00ad\u180e")
# Bidirectional overrides can make text display differently from how it reads
BIDI = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
# Unicode "tag" characters U+E0000..U+E007F: invisible, can smuggle a whole hidden ASCII message
TAG_RANGE = range(0xE0000, 0xE0080)

# Lookalike letters from Cyrillic/Greek -> Latin (small, common subset)
CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
        "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ո": "n",
        "α": "a", "ε": "e", "ο": "o", "ρ": "p", "ν": "v", "τ": "t", "ι": "i", "κ": "k",
        "Α": "a", "Ε": "e", "Ο": "o", "Ρ": "p", "С": "c", "Т": "t", "Н": "h", "І": "i",
    }
)

_DOTTED_LETTERS = re.compile(r"\b(?:[^\W\d_][.\-_]){3,}[^\W\d_]\b")
_SPACED_LETTERS = re.compile(r"\b(?:[^\W\d_] ){3,}[^\W\d_]\b")
_BASE64_BLOB = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


@dataclass
class HiddenContent:
    zero_width: int = 0
    bidi: int = 0
    tag_chars: int = 0
    confusables: int = 0


def inspect_hidden(text: str) -> HiddenContent:
    info = HiddenContent()
    for ch in text:
        if ch in ZERO_WIDTH:
            info.zero_width += 1
        elif ch in BIDI:
            info.bidi += 1
        elif ord(ch) in TAG_RANGE:
            info.tag_chars += 1
    # Count lookalike letters only when they sit inside otherwise-Latin words
    for word in re.findall(r"\w+", text):
        if any(c in CONFUSABLES_SET for c in word) and any("a" <= c.lower() <= "z" for c in word):
            info.confusables += 1
    return info


CONFUSABLES_SET = {chr(k) for k in CONFUSABLES}


def decode_tag_chars(text: str) -> str:
    """Reveal a message hidden in Unicode tag characters (U+E00xx maps to ASCII 0xxx)."""
    return "".join(chr(ord(c) - 0xE0000) for c in text if ord(c) in TAG_RANGE)


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = "".join(
        c for c in text if c not in ZERO_WIDTH and c not in BIDI and ord(c) not in TAG_RANGE
    )
    text = text.translate(CONFUSABLES).casefold()
    text = re.sub(r"[ \t\u00a0]+", " ", text)  # keep newlines: some rules are line-based
    # "i.g.n.o.r.e" / "i-g-n-o-r-e" -> "ignore", then "i g n o r e" -> "ignore"
    # (done in two passes so the space BETWEEN two obfuscated words survives)
    text = _DOTTED_LETTERS.sub(lambda m: re.sub(r"[.\-_]", "", m.group()), text)
    text = _SPACED_LETTERS.sub(lambda m: m.group().replace(" ", ""), text)
    return text


def decode_base64_blobs(text: str) -> list[str]:
    """Return decoded text for base64 blobs that decode to readable ASCII/UTF-8."""
    decoded: list[str] = []
    for blob in _BASE64_BLOB.findall(text):
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
            candidate = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        printable = sum(c.isprintable() or c in "\n\t" for c in candidate)
        if candidate and printable / len(candidate) > 0.95 and " " in candidate:
            decoded.append(candidate)
    return decoded
