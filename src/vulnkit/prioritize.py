"""Risk-based vulnerability prioritization.

CVSS says how bad a flaw *could* be. Priority should also reflect whether it is
being exploited (CISA KEV), how likely exploitation is (EPSS), where the asset is
exposed, and how much the asset matters. The rules are deliberately simple and
documented in docs/prioritization-model.md so they can be argued with and tuned.
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field

from .cvss import CvssError, calculate

# Priority -> remediation target in days (tune to your policy).
SLA_DAYS = {"P0": 3, "P1": 14, "P2": 30, "P3": 90}


@dataclass
class Vulnerability:
    id: str
    asset: str = "unknown"
    cve: str | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    exposure: str = "internal"  # "internet" | "internal"
    criticality: str = "medium"  # "high" | "medium" | "low"
    fix_available: bool = True
    compensating_control: bool = False
    kev: bool = False
    epss: float | None = None


@dataclass
class Priority:
    vuln: Vulnerability
    level: str
    sla_days: int
    reasons: list[str] = field(default_factory=list)


def load_kev(text: str) -> set[str]:
    """Parse the CISA Known Exploited Vulnerabilities JSON catalog into a set of CVE ids."""
    data = json.loads(text)
    return {item["cveID"] for item in data.get("vulnerabilities", []) if "cveID" in item}


def load_epss(text: str) -> dict[str, float]:
    """Parse an EPSS CSV (columns cve, epss, percentile; optional leading #comment line)."""
    lines = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    return {row["cve"]: float(row["epss"]) for row in reader}


def effective_score(v: Vulnerability) -> float:
    if v.cvss_score is not None:
        return v.cvss_score
    if v.cvss_vector:
        try:
            return calculate(v.cvss_vector).base_score
        except CvssError:
            return 0.0
    return 0.0


def prioritize(v: Vulnerability) -> Priority:
    score = effective_score(v)
    reasons = [f"CVSS {score:.1f}"]
    internet = v.exposure == "internet"
    epss = v.epss or 0.0

    if v.kev:
        reasons.append("known exploited (CISA KEV)")
    if epss >= 0.1:
        reasons.append(f"EPSS {epss:.2f}")
    if internet:
        reasons.append("internet-facing")
    if v.criticality == "high":
        reasons.append("high-criticality asset")

    level = "P3"
    if v.kev and (internet or v.criticality == "high"):
        level = "P0"
    elif score >= 9.0 and internet and epss >= 0.1:
        level = "P0"
    elif v.kev or (score >= 9.0 and (internet or v.criticality == "high")) or (score >= 7.0 and epss >= 0.5):
        level = "P1"
    elif score >= 7.0 or (score >= 4.0 and internet and epss >= 0.1):
        level = "P2"

    if v.compensating_control and level in ("P0", "P1") and not v.kev:
        level = "P2" if level == "P1" else "P1"
        reasons.append("lowered one level: compensating control verified")

    if not v.fix_available:
        reasons.append("no fix available: track mitigation, do not just wait")

    return Priority(vuln=v, level=level, sla_days=SLA_DAYS[level], reasons=reasons)


def prioritize_all(
    vulns: list[Vulnerability], kev: set[str] | None = None, epss: dict[str, float] | None = None
):
    """Enrich with KEV/EPSS feeds (when given) and return priorities sorted most urgent first."""
    kev = kev or set()
    epss = epss or {}
    for v in vulns:
        if v.cve and v.cve in kev:
            v.kev = True
        if v.cve and v.epss is None and v.cve in epss:
            v.epss = epss[v.cve]
    results = [prioritize(v) for v in vulns]
    return sorted(results, key=lambda p: (p.level, -effective_score(p.vuln), p.vuln.id))


def vulnerabilities_from_json(text: str) -> list[Vulnerability]:
    allowed = set(Vulnerability.__dataclass_fields__)
    return [Vulnerability(**{k: v for k, v in item.items() if k in allowed}) for item in json.loads(text)]


def to_markdown(results: list[Priority]) -> str:
    lines = [
        "| Priority | SLA | ID | CVE | Asset | Why |",
        "|---|---|---|---|---|---|",
    ]
    for p in results:
        v = p.vuln
        lines.append(
            f"| {p.level} | {p.sla_days}d | {v.id} | {v.cve or '-'} | {v.asset} | {'; '.join(p.reasons)} |"
        )
    return "\n".join(lines)
