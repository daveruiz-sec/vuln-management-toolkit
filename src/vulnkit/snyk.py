"""Summarize `snyk test --json` output (single project object or a list of them)."""

from __future__ import annotations

import json
from collections import Counter

ORDER = ["critical", "high", "medium", "low"]


def load(text: str) -> list[dict]:
    data = json.loads(text)
    projects = data if isinstance(data, list) else [data]
    vulns: list[dict] = []
    for project in projects:
        name = project.get("projectName") or project.get("displayTargetFile") or "project"
        for v in project.get("vulnerabilities", []) or []:
            vulns.append({**v, "_project": name})
    return vulns


def summarize(vulns: list[dict]) -> dict:
    # Snyk repeats an issue once per dependency path; count unique (id, package, version).
    unique = {(v.get("id"), v.get("packageName"), v.get("version")): v for v in vulns}.values()
    by_sev = Counter(v.get("severity", "low") for v in unique)
    fixable = [v for v in unique if v.get("isUpgradable") or v.get("isPatchable") or v.get("fixedIn")]
    by_pkg = Counter(v.get("packageName", "?") for v in unique)
    return {
        "total": len(unique),
        "by_severity": {s: by_sev.get(s, 0) for s in ORDER},
        "fixable": len(fixable),
        "fixable_pct": round(100 * len(fixable) / len(unique), 1) if unique else 0.0,
        "top_packages": by_pkg.most_common(5),
        "items": sorted(
            unique,
            key=lambda v: (ORDER.index(v.get("severity", "low")), -float(v.get("cvssScore") or 0)),
        ),
    }


def to_markdown(summary: dict, limit: int = 15) -> str:
    sev = summary["by_severity"]
    out = [
        "# Dependency vulnerability summary",
        "",
        f"**{summary['total']} unique issues**: "
        + ", ".join(f"{sev[s]} {s}" for s in ORDER)
        + f". {summary['fixable']} ({summary['fixable_pct']}%) have an upgrade or patch available.",
        "",
        "## Top vulnerable packages",
        "",
    ]
    out += [f"- `{pkg}`: {count}" for pkg, count in summary["top_packages"]] or ["- none"]
    out += [
        "",
        f"## Highest-severity issues (top {limit})",
        "",
        "| Severity | CVSS | Package | Issue | Fix |",
        "|---|---|---|---|---|",
    ]
    for v in summary["items"][:limit]:
        fixed = ", ".join(v.get("fixedIn") or []) or ("patch" if v.get("isPatchable") else "-")
        cves = ", ".join((v.get("identifiers") or {}).get("CVE", [])) or v.get("id", "")
        out.append(
            f"| {v.get('severity')} | {v.get('cvssScore', '-')} | {v.get('packageName')}@{v.get('version')} "
            f"| {cves}: {v.get('title', '')} | {fixed} |"
        )
    return "\n".join(out)
