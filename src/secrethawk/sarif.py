from __future__ import annotations

from .models import SecretFinding


def to_sarif(findings: list[SecretFinding]) -> dict:
    rules = {}
    for finding in findings:
        rules[finding.rule_id] = {
            "id": finding.rule_id,
            "name": finding.title,
            "shortDescription": {"text": finding.title},
            "fullDescription": {"text": finding.message},
            "defaultConfiguration": {"level": _sarif_level(finding.severity)},
        }

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SecretHawk",
                        "informationUri": "https://github.com/your-name/secrethawk",
                        "rules": list(rules.values()),
                    }
                },
                "results": [
                    {
                        "ruleId": finding.rule_id,
                        "level": _sarif_level(finding.severity),
                        "message": {"text": f"{finding.title}: {finding.masked_value}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": finding.path},
                                    "region": {
                                        "startLine": finding.line,
                                        "startColumn": finding.column,
                                    },
                                }
                            }
                        ],
                        "partialFingerprints": {"primaryLocationLineHash": finding.fingerprint},
                    }
                    for finding in findings
                ],
            }
        ],
    }


def _sarif_level(severity: str) -> str:
    if severity in {"critical", "high"}:
        return "error"
    if severity == "medium":
        return "warning"
    return "note"
