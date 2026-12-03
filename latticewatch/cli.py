"""Command-line interface: python -m latticewatch scan <path> [options]."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .report.html import render_html
from .report.json_report import build_report
from .report.sarif import build_sarif
from .rules import default_rules_dir, load_rules
from .scanner import scan_path
from .scoring import band, score_all


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="latticewatch",
        description="Scan a codebase for quantum-vulnerable cryptography and produce a "
                    "migration plan mapped to the NIST PQC standards (FIPS 203/204/205).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan a file or directory")
    scan.add_argument("target", help="file or directory to scan")
    scan.add_argument("--rules", default=str(default_rules_dir()),
                      help="directory of JSON detection rules (default: bundled rules)")
    scan.add_argument("--format", choices=["json", "sarif", "html", "all"], default="json")
    scan.add_argument("--output", "-o", help="output file (or directory for --format all)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command != "scan":
        return 2

    try:
        rules = load_rules(args.rules)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    findings = score_all(scan_path(args.target, rules))

    counts: dict[str, int] = {}
    for f in findings:
        b = band(f.priority)
        counts[b] = counts.get(b, 0) + 1
    print(f"LatticeWatch: {len(findings)} findings in {args.target} "
          f"({', '.join(f'{k}: {v}' for k, v in sorted(counts.items())) or 'clean'})")

    if args.format == "json":
        payload = json.dumps(build_report(findings, args.target), indent=2)
    elif args.format == "sarif":
        payload = json.dumps(build_sarif(findings, args.target), indent=2)
    elif args.format == "html":
        payload = render_html(findings, args.target)
    else:  # all
        out_dir = Path(args.output or "latticewatch-report")
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "report.json").write_text(json.dumps(build_report(findings, args.target), indent=2))
        (out_dir / "report.sarif").write_text(json.dumps(build_sarif(findings, args.target), indent=2))
        (out_dir / "report.html").write_text(render_html(findings, args.target))
        print(f"wrote {out_dir}/report.json, report.sarif, report.html")
        return 0

    if args.output:
        Path(args.output).write_text(payload)
        print(f"wrote {args.output}")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
