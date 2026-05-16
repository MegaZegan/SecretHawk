from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from pathlib import Path
from typing import Iterable

from .models import SecretFinding

ALLOWLIST_MARKER = "secrethawk: allow"
DEFAULT_EXCLUDES = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    "dist",
    "build",
}


class SecretRule:
    def __init__(self, rule_id: str, title: str, pattern: str, severity: str = "high") -> None:
        self.rule_id = rule_id
        self.title = title
        self.pattern = re.compile(pattern)
        self.severity = severity


RULES = [
    SecretRule("SH-001", "AWS access key id", r"\bAKIA[0-9A-Z]{16}\b", "high"),
    SecretRule("SH-002", "GitHub token", r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b", "critical"),
    SecretRule("SH-003", "Slack token", r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b", "high"),
    SecretRule("SH-004", "Private key material", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "critical"),
    SecretRule(
        "SH-005",
        "Generic secret assignment",
        r"(?i)\b(api[_-]?key|secret|token|password)\b\s*[:=]\s*['\"]([^'\"]{12,})['\"]",
        "medium",
    ),
]


def scan_paths(paths: Iterable[str | Path]) -> list[SecretFinding]:
    findings: list[SecretFinding] = []
    for path in _iter_files(paths):
        findings.extend(scan_file(path))
    return sorted(_dedupe(findings), key=lambda finding: finding.sort_key())


def scan_file(path: str | Path) -> list[SecretFinding]:
    file_path = Path(path)
    try:
        content = file_path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return []

    findings: list[SecretFinding] = []
    for line_number, line in enumerate(content.splitlines(), start=1):
        if ALLOWLIST_MARKER in line:
            continue
        for rule in RULES:
            for match in rule.pattern.finditer(line):
                value = match.group(2) if rule.rule_id == "SH-005" and match.lastindex else match.group(0)
                findings.append(
                    _finding(
                        rule,
                        file_path,
                        line_number,
                        match.start() + 1,
                        value,
                        f"{rule.title} pattern matched.",
                    )
                )
        findings.extend(_entropy_findings(file_path, line, line_number))
    return findings


def _entropy_findings(path: Path, line: str, line_number: int) -> list[SecretFinding]:
    findings: list[SecretFinding] = []
    for match in re.finditer(r"\b[A-Za-z0-9+/=_-]{24,}\b", line):
        token = match.group(0)
        if _looks_like_noise(token):
            continue
        entropy = shannon_entropy(token)
        if entropy >= 4.25:
            findings.append(
                _finding(
                    SecretRule("SH-900", "High entropy token", "", "medium"),
                    path,
                    line_number,
                    match.start() + 1,
                    token,
                    f"High entropy token detected with entropy {entropy:.2f}.",
                )
            )
    return findings


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def mask_secret(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}...{value[-4:]}"


def _finding(
    rule: SecretRule,
    path: Path,
    line_number: int,
    column: int,
    value: str,
    message: str,
) -> SecretFinding:
    fingerprint = hashlib.sha256(f"{path}:{line_number}:{column}:{value}".encode()).hexdigest()[:16]
    return SecretFinding(
        rule_id=rule.rule_id,
        title=rule.title,
        severity=rule.severity,
        path=str(path),
        line=line_number,
        column=column,
        fingerprint=fingerprint,
        masked_value=mask_secret(value),
        message=message,
    )


def _iter_files(paths: Iterable[str | Path]) -> Iterable[Path]:
    for raw_path in paths:
        path = Path(raw_path)
        if path.is_file():
            yield path
            continue
        for child in path.rglob("*"):
            if child.is_file() and not any(part in DEFAULT_EXCLUDES for part in child.parts):
                yield child


def _dedupe(findings: list[SecretFinding]) -> list[SecretFinding]:
    seen: set[tuple[str, int, int, str]] = set()
    unique: list[SecretFinding] = []
    for finding in findings:
        key = (finding.path, finding.line, finding.column, finding.masked_value)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


def _looks_like_noise(token: str) -> bool:
    lowered = token.lower()
    if lowered.startswith(("http", "arn:")):
        return True
    if token.isdigit():
        return True
    return len(set(token)) < 8
