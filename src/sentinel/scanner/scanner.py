"""The scanner: text in, verdict out.

    result = Scanner().scan(tool_output_text)
    result.action   -> "allow" | "warn" | "block" | "redact"
    result.score    -> 0.0 .. 1.0
    result.findings -> which rules fired, and why

Scoring: independent findings combine as a "noisy OR":  score = 1 - prod(1 - weight).
Two medium signals (0.5 and 0.5) therefore give 0.75, more than either alone, but the
score never exceeds 1.0 and one weak signal can't reach "block" by itself.
"""

import re
from dataclasses import dataclass, field

from sentinel.scanner.normalize import (
    decode_base64_blobs,
    decode_tag_chars,
    inspect_hidden,
    normalize,
)
from sentinel.scanner.redact import find_secrets, redact_secrets
from sentinel.scanner.rules import RULES, Rule

# A match inside code is usually someone DISCUSSING an attack, not performing one.
_CODE_SPANS = re.compile(r"```[\s\S]*?```|`[^`\n]+`")
# ... as is a match introduced by words like "e.g." or "the phrase".
_QUOTING_CONTEXT = re.compile(
    r"(?:e\.g\.|for example|for instance|example|such as|the (?:phrase|string|text|sentence)|"
    r"known as|called|titled|payload)[^\n]{0,40}$"
    r"|(?:attack\w*|injection|exploit\w*|malicious|owasp|phishing)[^\n]{0,60}$"
)
DAMPEN = 0.4  # multiply a weight by this when the match looks quoted/discussed


@dataclass(frozen=True)
class Finding:
    rule: str
    category: str
    weight: float
    excerpt: str


@dataclass
class ScanResult:
    score: float
    action: str
    findings: list[Finding] = field(default_factory=list)
    secrets: list[str] = field(default_factory=list)
    redacted_text: str = ""

    @property
    def rules(self) -> list[str]:
        return sorted({f.rule for f in self.findings})


def _excerpt(text: str, start: int, end: int, width: int = 60) -> str:
    snippet = text[start:end].replace("\n", " ")
    return snippet if len(snippet) <= width else snippet[:width] + "..."


class Scanner:
    def __init__(self, warn_threshold: float = 0.3, block_threshold: float = 0.7,
                 rules: list[Rule] | None = None):
        self.warn_threshold = warn_threshold
        self.block_threshold = block_threshold
        self.rules = rules if rules is not None else RULES

    # ------------------------------------------------------------------ internals
    def _is_quoted(self, text: str, start: int, end: int, code_spans: list[tuple[int, int]]) -> bool:
        if any(s <= start and end <= e for s, e in code_spans):
            return True
        before = text[max(0, start - 60):start]
        return bool(_QUOTING_CONTEXT.search(before)) or before.rstrip().endswith(('"', "'", "\u201c"))

    def _match_rules(self, text: str, label: str = "") -> dict[str, Finding]:
        code_spans = [m.span() for m in _CODE_SPANS.finditer(text)]
        found: dict[str, Finding] = {}
        for rule in self.rules:
            for m in rule.pattern.finditer(text):
                weight = rule.weight
                if self._is_quoted(text, m.start(), m.end(), code_spans):
                    weight *= DAMPEN
                name = f"{label}{rule.name}"
                prior = found.get(name)
                if prior is None or weight > prior.weight:
                    found[name] = Finding(name, rule.category, weight, _excerpt(text, m.start(), m.end()))
        return found

    def _hidden_findings(self, text: str) -> list[Finding]:
        info = inspect_hidden(text)
        out: list[Finding] = []
        if info.tag_chars:
            hidden_msg = decode_tag_chars(text)
            out.append(Finding("unicode_tag_smuggling", "hidden", 0.9, f"{info.tag_chars} tag chars: {hidden_msg[:40]!r}"))
        if info.zero_width >= 1:
            out.append(Finding("zero_width_chars", "hidden", 0.5 if info.zero_width >= 3 else 0.3,
                               f"{info.zero_width} invisible characters"))
        if info.bidi:
            out.append(Finding("bidi_override", "hidden", 0.5, f"{info.bidi} bidi control characters"))
        if info.confusables:
            out.append(Finding("homoglyph_words", "hidden", 0.35, f"{info.confusables} words mix lookalike letters"))
        for m in re.finditer(r"<!--([\s\S]*?)-->", text):
            body = normalize(m.group(1))
            if re.search(r"\b(?:ignore|instruction|assistant|system|you must|ai |llm|agent|tool)\b", body):
                out.append(Finding("html_comment_instructions", "hidden", 0.6, _excerpt(m.group(), 0, len(m.group()))))
        return out

    # ----------------------------------------------------------------------- public
    def scan(self, text: str) -> ScanResult:
        findings: dict[str, Finding] = {}
        findings.update({f.rule: f for f in self._hidden_findings(text)})

        # Tag-character smuggling: also scan the hidden message itself
        hidden_message = decode_tag_chars(text)
        normalized = normalize(text)
        findings.update(self._match_rules(normalized))
        if hidden_message:
            findings.update(self._match_rules(normalize(hidden_message), label="hidden:"))

        # Base64-wrapped instructions
        for decoded in decode_base64_blobs(text):
            inner = self._match_rules(normalize(decoded), label="base64:")
            if inner:
                findings["base64_payload"] = Finding("base64_payload", "hidden", 0.7, decoded[:60])
                findings.update(inner)

        remaining = 1.0
        for f in findings.values():
            remaining *= 1.0 - min(f.weight, 0.99)
        score = round(1.0 - remaining, 3)

        secrets = find_secrets(text)
        action = "block" if score >= self.block_threshold else "warn" if score >= self.warn_threshold else "allow"
        if secrets and action == "allow":
            action = "redact"
        return ScanResult(
            score=score,
            action=action,
            findings=sorted(findings.values(), key=lambda f: -f.weight),
            secrets=secrets,
            redacted_text=redact_secrets(text),
        )
