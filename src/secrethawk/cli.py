from __future__ import annotations

import argparse
import json
from pathlib import Path

from .sarif import to_sarif
from .scanner import scan_paths


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secrethawk",
        description="Scan local repositories for likely exposed secrets.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan = subparsers.add_parser("scan", help="Scan files or directories.")
    scan.add_argument("paths", nargs="+", help="Files or directories to scan.")
    scan.add_argument("--json", action="store_true", help="Print JSON findings.")
    scan.add_argument("--sarif", help="Write SARIF output to this path.")
    scan.add_argument("--fail-on-findings", action="store_true", help="Return 1 when findings exist.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        findings = scan_paths(args.paths)
        if args.sarif:
            sarif_path = Path(args.sarif)
            sarif_path.parent.mkdir(parents=True, exist_ok=True)
            sarif_path.write_text(json.dumps(to_sarif(findings), indent=2), encoding="utf-8")
        if args.json:
            print(json.dumps([finding.__dict__ for finding in findings], indent=2))
        else:
            _print_findings(findings)
            if args.sarif:
                print(f"\nSARIF written to {args.sarif}")
        return 1 if args.fail_on_findings and findings else 0
    return 2


def _print_findings(findings) -> None:
    print("SecretHawk Scan")
    print("===============")
    print(f"Findings: {len(findings)}")
    print()
    for finding in findings:
        print(
            f"[{finding.severity.upper()}] {finding.rule_id} {finding.path}:"
            f"{finding.line}:{finding.column} {finding.title}"
        )
        print(f"  Value: {finding.masked_value}")
        print(f"  {finding.message}")
        print()
