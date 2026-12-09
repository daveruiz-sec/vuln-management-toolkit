"""Command line interface: ``vulnkit <command>``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import cve_record, prioritize, sbom, snyk
from .cvss import CvssError, calculate


def _read(path: str) -> str:
    return Path(path).read_text(encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vulnkit", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("cvss", help="Compute a CVSS 3.1 base score from a vector")
    p.add_argument("vector")

    p = sub.add_parser("triage", help="Prioritize vulnerabilities from a JSON list")
    p.add_argument("findings")
    p.add_argument("--kev", help="CISA KEV catalog JSON (downloaded separately)")
    p.add_argument("--epss", help="EPSS CSV (downloaded separately)")

    p = sub.add_parser("snyk", help="Summarize `snyk test --json` output")
    p.add_argument("report")
    p.add_argument("--limit", type=int, default=15)

    p = sub.add_parser("sbom", help="Summarize a CycloneDX JSON SBOM")
    p.add_argument("bom")

    p = sub.add_parser("cve-check", help="Structural check of a CVE Record Format 5.x JSON file")
    p.add_argument("record")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "cvss":
        try:
            result = calculate(args.vector)
        except CvssError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"{result.base_score:.1f} {result.severity}", end=" ")
        print(f"(impact {result.impact}, exploitability {result.exploitability})")
        return 0

    if args.command == "triage":
        vulns = prioritize.vulnerabilities_from_json(_read(args.findings))
        kev = prioritize.load_kev(_read(args.kev)) if args.kev else None
        epss = prioritize.load_epss(_read(args.epss)) if args.epss else None
        print(prioritize.to_markdown(prioritize.prioritize_all(vulns, kev, epss)))
        return 0

    if args.command == "snyk":
        print(snyk.to_markdown(snyk.summarize(snyk.load(_read(args.report))), args.limit))
        return 0

    if args.command == "sbom":
        try:
            print(sbom.to_markdown(sbom.summarize(_read(args.bom))))
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.command == "cve-check":
        problems = cve_record.validate(_read(args.record))
        for problem in problems:
            print(f"- {problem}")
        print("OK" if not problems else f"{len(problems)} problem(s)")
        return 1 if problems else 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
