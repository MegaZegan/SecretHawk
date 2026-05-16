from __future__ import annotations

from pathlib import Path

from secrethawk.scanner import mask_secret, scan_file, scan_paths, shannon_entropy


def test_sample_scan_detects_expected_rules() -> None:
    findings = scan_paths(["samples"])
    rule_ids = {finding.rule_id for finding in findings}

    assert "SH-001" in rule_ids
    assert "SH-002" in rule_ids
    assert "SH-005" in rule_ids


def test_allowlist_comment_suppresses_line(tmp_path: Path) -> None:
    sample = tmp_path / "config.env"
    sample.write_text('API_KEY="abc123456789SECRET" # secrethawk: allow\n', encoding="utf-8")

    assert scan_file(sample) == []


def test_masking_and_entropy_are_stable() -> None:
    assert mask_secret("abcdefghijklmnop") == "abcd...mnop"
    assert shannon_entropy("aaaaaaaa") == 0.0
    assert shannon_entropy("aB9_zK2mQ8xP7vN3") > 3.0
