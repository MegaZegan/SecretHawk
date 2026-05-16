from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SecretFinding:
    rule_id: str
    title: str
    severity: str
    path: str
    line: int
    column: int
    fingerprint: str
    masked_value: str
    message: str

    def sort_key(self) -> tuple[str, int, int, str]:
        return (self.path, self.line, self.column, self.rule_id)
