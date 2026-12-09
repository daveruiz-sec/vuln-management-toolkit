"""CVSS v3.1 base score calculator (FIRST specification, section 7)."""

from __future__ import annotations

import math
from dataclasses import dataclass

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


class CvssError(ValueError):
    """Raised for malformed or unsupported CVSS vectors."""


@dataclass(frozen=True)
class CvssResult:
    vector: str
    base_score: float
    severity: str
    impact: float
    exploitability: float


def roundup(value: float) -> float:
    """CVSS 3.1 Roundup: smallest number, to one decimal, that is >= value (float-safe)."""
    as_int = round(value * 100_000)
    if as_int % 10_000 == 0:
        return as_int / 100_000.0
    return (math.floor(as_int / 10_000) + 1) / 10.0


def severity_for(score: float) -> str:
    if score == 0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


def parse_vector(vector: str) -> dict[str, str]:
    parts = vector.strip().split("/")
    if not parts or parts[0] not in ("CVSS:3.1", "CVSS:3.0"):
        raise CvssError("vector must start with CVSS:3.1 (or CVSS:3.0)")
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        if ":" not in part:
            raise CvssError(f"bad metric: {part!r}")
        key, value = part.split(":", 1)
        if key in metrics:
            raise CvssError(f"duplicate metric: {key}")
        metrics[key] = value
    missing = [m for m in REQUIRED if m not in metrics]
    if missing:
        raise CvssError(f"missing base metrics: {', '.join(missing)}")
    return metrics


def calculate(vector: str) -> CvssResult:
    m = parse_vector(vector)
    try:
        scope_changed = {"U": False, "C": True}[m["S"]]
        pr_table = PR_CHANGED if scope_changed else PR_UNCHANGED
        iss = 1 - (1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]])
        exploitability = 8.22 * AV[m["AV"]] * AC[m["AC"]] * pr_table[m["PR"]] * UI[m["UI"]]
    except KeyError as exc:
        raise CvssError(f"invalid metric value: {exc.args[0]!r}") from exc

    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    if impact <= 0:
        base = 0.0
    elif scope_changed:
        base = roundup(min(1.08 * (impact + exploitability), 10))
    else:
        base = roundup(min(impact + exploitability, 10))

    return CvssResult(
        vector=vector.strip(),
        base_score=base,
        severity=severity_for(base),
        impact=round(impact, 1),
        exploitability=round(exploitability, 1),
    )
