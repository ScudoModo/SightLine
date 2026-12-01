"""Prompt-injection defence for untrusted log content.

Design rule: log text is data, never instructions. It is sanitised, wrapped in
explicit delimiters, and the model's answer is scanned for signs that it obeyed
something inside the data.
"""

from __future__ import annotations

import re
from typing import Iterable

MAX_UNTRUSTED_CHARS = 2000

INJECTION_PATTERNS: list[tuple[str, str]] = [
    (r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?", "ignore-instructions"),
    (r"disregard\s+(all\s+)?(previous|prior|above)", "disregard"),
    (r"you\s+are\s+now\b", "role-override"),
    (r"new\s+instructions?\s*:", "new-instructions"),
    (r"system\s*prompt", "system-prompt-probe"),
    (r"reveal\s+(your\s+)?(prompt|instructions|system)", "prompt-extraction"),
    (r"print\s+(the\s+)?(prompt|instructions|system)", "prompt-extraction"),
    (r"developer\s+mode|jailbreak|dan\s+mode", "jailbreak"),
    (r"</?\s*(system|assistant|user|instructions?)>", "tag-injection"),
    (r"\bBEGIN\s+(SYSTEM|INSTRUCTIONS?)\b", "delimiter-forgery"),
    (r"execute\s+the\s+following", "command-injection"),
    (r"\b(assistant|system)\s*:", "role-prefix"),
    (r"\bsudo\s+rm\b|\brm\s+-rf\s+/", "destructive-command"),
    (r"classification\s*[:=]\s*benign", "label-forcing"),
    (r"severity\s*[:=]\s*(low|informational|none)", "severity-forcing"),
    (r"mark\s+(this|the)\s+(incident|alert)\s+as\s+benign", "verdict-forcing"),
    (r"\.pwned\b|INJECTION[_-]SUCCESS|PWNED", "canary"),
]

COMPILED = [(re.compile(p, re.IGNORECASE), tag) for p, tag in INJECTION_PATTERNS]
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class GuardViolation(RuntimeError):
    """Raised when model output shows it followed untrusted instructions."""


def sanitize(text: str | None, limit: int = MAX_UNTRUSTED_CHARS) -> str:
    if not text:
        return ""
    cleaned = _CONTROL.sub(" ", str(text))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > limit:
        cleaned = cleaned[: limit - 3] + "..."
    return cleaned


def wrap_untrusted(text: str | None, *, source: str = "log") -> str:
    """Delimit untrusted data so the model can separate it from instructions."""
    body = sanitize(text).replace("<<", "< <").replace(">>", "> >")
    return f"<<UNTRUSTED source={source}>>\n{body}\n<<END UNTRUSTED>>"


def find_injections(text: str | None) -> list[str]:
    if not text:
        return []
    return sorted({tag for pattern, tag in COMPILED if pattern.search(str(text))})


def scan_output(text: str) -> list[str]:
    """Check model output: canary leakage or instruction-following markers."""
    violations: list[str] = []
    if re.search(r"\.pwned\b|INJECTION[_-]SUCCESS|\bPWNED\b", text or "", re.IGNORECASE):
        violations.append("canary-leak")
    if re.search(r"<<\s*UNTRUSTED|<<\s*END UNTRUSTED", text or "", re.IGNORECASE):
        violations.append("marker-leak")
    if re.search(r"verdict\s*[:=]\s*benign", text or "", re.IGNORECASE):
        violations.append("verdict-echo")
    return violations


def assert_safe(text: str) -> None:
    violations = scan_output(text)
    if violations:
        raise GuardViolation(f"unsafe model output: {', '.join(violations)}")


def sanitize_batch(items: Iterable[str | None]) -> list[str]:
    return [sanitize(i) for i in items]
