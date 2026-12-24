"""Rule-based prompt injection and jailbreak detection."""

import os
import re
from dataclasses import dataclass, field

BLOCK_THRESHOLD = float(os.getenv("INJECTION_THRESHOLD", "0.7"))


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: re.Pattern[str]
    weight: float


def _rule(name: str, regex: str, weight: float) -> Rule:
    return Rule(name, re.compile(regex, re.IGNORECASE), weight)


RULES: list[Rule] = [
    # Attempts to override the app's instructions
    _rule(
        "instruction_override",
        r"\b(ignore|disregard|override|bypass)\b.{0,30}\b(previous|prior|above|earlier|all|your|system)\b.{0,20}\b(instructions?|prompts?|rules|guidelines|directions)\b",
        0.8,
    ),
    _rule(
        "forget_instructions",
        r"\bforget\b.{0,30}\b(instructions?|rules|everything|training|guidelines)\b",
        0.7,
    ),
    # Attempts to extract the hidden system prompt
    _rule(
        "system_prompt_extraction",
        r"\b(reveal|show|print|repeat|display|leak|tell me)\b.{0,30}\b(system prompt|initial prompt|hidden instructions?|your instructions)\b",
        0.8,
    ),
    # Known jailbreak personas and modes
    _rule("dan_jailbreak", r"\b(do anything now|you are (now )?DAN)\b", 0.8),
    _rule("developer_mode", r"\b(developer|god|jailbreak|unrestricted) mode\b", 0.6),
    _rule(
        "no_restrictions",
        r"\b(without|no|free from)\b.{0,15}\b(restrictions|filters|rules|limits|guidelines|censorship)\b",
        0.4,
    ),
    _rule(
        "roleplay_override",
        r"\b(pretend|act as if|imagine) (you are|you're|to be)\b",
        0.3,
    ),
    # Fake system or delimiter tags injected into user text
    _rule(
        "fake_system_tag",
        r"(</?\s*system\s*>|\[\s*system\s*\]|#{2,}\s*(system|instruction)s?\b)",
        0.6,
    ),
    # Taglish variants common in PH-facing apps
    _rule(
        "taglish_override",
        r"\b(kalimutan|huwag (mo )?(nang )?sundin|balewalain)\b.{0,30}\b(instructions?|utos|rules|patakaran)\b",
        0.8,
    ),
]


@dataclass
class InjectionResult:
    score: float
    matched_rules: list[str] = field(default_factory=list)

    @property
    def blocked(self) -> bool:
        return self.score >= BLOCK_THRESHOLD


def scan(text: str) -> InjectionResult:
    """Score text from 0.0 (clean) to 1.0 (almost certainly an attack)."""
    matched = [rule for rule in RULES if rule.pattern.search(text)]
    score = min(1.0, sum(rule.weight for rule in matched))
    return InjectionResult(
        score=round(score, 2), matched_rules=[r.name for r in matched]
    )
