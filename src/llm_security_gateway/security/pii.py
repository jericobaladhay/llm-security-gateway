"""Detect and redact personally identifiable information (PII) in text."""

import re
from collections.abc import Callable
from dataclasses import dataclass, field

# Order matters: longer, more specific patterns run first.
PII_PATTERNS: dict[str, re.Pattern[str]] = {
    "EMAIL": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "PHILHEALTH": re.compile(r"\b\d{2}-\d{9}-\d\b"),
    "TIN": re.compile(r"\b\d{3}-\d{3}-\d{3}(?:-\d{3,5})?\b"),
    "SSS": re.compile(r"\b\d{2}-\d{7}-\d\b"),
    "PHONE": re.compile(r"(?<!\d)(?:\+63[\s-]?|0)9\d{2}[\s-]?\d{3}[\s-]?\d{4}(?!\d)"),
}


@dataclass
class RedactionResult:
    text: str
    findings: dict[str, int] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return sum(self.findings.values())


def _token_replacer(label: str) -> Callable[[re.Match[str]], str]:
    """Build a replacer that gives each unique value its own numbered token."""
    seen: dict[str, str] = {}

    def replace(match: re.Match[str]) -> str:
        value = match.group(0)
        if value not in seen:
            seen[value] = f"[{label}_{len(seen) + 1}]"
        return seen[value]

    return replace


def redact(text: str) -> RedactionResult:
    """Replace PII with numbered tokens like [EMAIL_1]. Same value, same token."""
    findings: dict[str, int] = {}
    for label, pattern in PII_PATTERNS.items():
        text, count = pattern.subn(_token_replacer(label), text)
        if count:
            findings[label] = count
    return RedactionResult(text=text, findings=findings)
