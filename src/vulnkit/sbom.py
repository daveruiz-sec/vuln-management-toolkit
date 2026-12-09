"""Summarize and sanity-check a CycloneDX JSON SBOM."""

from __future__ import annotations

import json
from collections import Counter


def summarize(text: str) -> dict:
    bom = json.loads(text)
    if bom.get("bomFormat") != "CycloneDX":
        raise ValueError("not a CycloneDX document (bomFormat != CycloneDX)")
    components = bom.get("components", []) or []

    types = Counter(c.get("type", "unknown") for c in components)
    licenses: Counter[str] = Counter()
    for c in components:
        found = []
        for entry in c.get("licenses", []) or []:
            lic = entry.get("license", {})
            found.append(lic.get("id") or lic.get("name") or entry.get("expression") or "unknown")
        licenses.update(found or ["(none declared)"])

    seen: Counter[tuple[str, str]] = Counter((c.get("name", "?"), c.get("version", "?")) for c in components)
    problems = {
        "missing_version": [c.get("name", "?") for c in components if not c.get("version")],
        "missing_purl": [c.get("name", "?") for c in components if not c.get("purl")],
        "duplicates": [f"{n}@{v}" for (n, v), count in seen.items() if count > 1],
    }
    vulnerabilities = bom.get("vulnerabilities", []) or []
    return {
        "spec_version": bom.get("specVersion"),
        "component_count": len(components),
        "types": dict(types),
        "licenses": dict(licenses.most_common()),
        "problems": problems,
        "vulnerability_count": len(vulnerabilities),
    }


def to_markdown(summary: dict) -> str:
    p = summary["problems"]
    type_counts = ", ".join(f"{v} {k}" for k, v in summary["types"].items())
    lines = [
        "# SBOM summary",
        "",
        f"- CycloneDX spec: {summary['spec_version']}",
        f"- Components: {summary['component_count']} ({type_counts})",
        f"- Embedded vulnerabilities (VEX): {summary['vulnerability_count']}",
        "",
        "## Licenses",
        "",
    ]
    lines += [f"- {name}: {count}" for name, count in summary["licenses"].items()]
    lines += ["", "## Quality problems", ""]
    lines += [
        f"- Missing version: {len(p['missing_version'])}",
        f"- Missing purl (hurts vulnerability matching): {len(p['missing_purl'])}",
        f"- Duplicate components: {len(p['duplicates'])}",
    ]
    return "\n".join(lines)
