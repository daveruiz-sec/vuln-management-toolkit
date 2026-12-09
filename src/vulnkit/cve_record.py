"""Structural checks for CVE Record Format 5.x JSON (the format used to publish CVEs).

This is a fast, offline pre-check for the fields CVE Services requires for a
PUBLISHED record produced by a CNA. For authoritative validation, validate against
the official JSON schema from https://github.com/CVEProject/cve-schema (see README).
"""

from __future__ import annotations

import json
import re

CVE_ID = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$")
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def validate(text: str) -> list[str]:
    """Return a list of problems (empty means the record passes the structural checks)."""
    try:
        record = json.loads(text)
    except json.JSONDecodeError as exc:
        return [f"invalid JSON: {exc}"]

    problems: list[str] = []
    if record.get("dataType") != "CVE_RECORD":
        problems.append('dataType must be "CVE_RECORD"')
    if not str(record.get("dataVersion", "")).startswith("5."):
        problems.append("dataVersion must be 5.x")

    meta = record.get("cveMetadata", {})
    if not CVE_ID.match(str(meta.get("cveId", ""))):
        problems.append("cveMetadata.cveId is missing or malformed")
    if meta.get("state") not in ("PUBLISHED", "RESERVED", "REJECTED"):
        problems.append("cveMetadata.state must be PUBLISHED, RESERVED or REJECTED")
    if not UUID.match(str(meta.get("assignerOrgId", ""))):
        problems.append("cveMetadata.assignerOrgId must be a UUID")
    if meta.get("state") != "PUBLISHED":
        return problems

    cna = record.get("containers", {}).get("cna")
    if not cna:
        return [*problems, "containers.cna is required for a published record"]

    if not UUID.match(str(cna.get("providerMetadata", {}).get("orgId", ""))):
        problems.append("containers.cna.providerMetadata.orgId must be a UUID")

    descriptions = cna.get("descriptions") or []
    if not any(d.get("lang", "").startswith("en") and d.get("value") for d in descriptions):
        problems.append("an English description is required")

    affected = cna.get("affected") or []
    if not affected:
        problems.append("at least one affected product is required")
    for i, product in enumerate(affected):
        if not product.get("vendor") or not product.get("product"):
            problems.append(f"affected[{i}] needs vendor and product")
        if not product.get("versions") and not product.get("defaultStatus"):
            problems.append(f"affected[{i}] needs versions or defaultStatus")

    references = cna.get("references") or []
    if not references:
        problems.append("at least one reference is required")
    for i, ref in enumerate(references):
        if not str(ref.get("url", "")).startswith(("http://", "https://")):
            problems.append(f"references[{i}].url must be http(s)")

    for i, metric in enumerate(cna.get("metrics") or []):
        v31 = metric.get("cvssV3_1")
        if v31:
            from .cvss import CvssError, calculate

            try:
                result = calculate(v31.get("vectorString", ""))
            except CvssError as exc:
                problems.append(f"metrics[{i}] bad vector: {exc}")
                continue
            if abs(result.base_score - float(v31.get("baseScore", -1))) > 1e-9:
                problems.append(
                    f"metrics[{i}] baseScore {v31.get('baseScore')} does not match vector "
                    f"(computed {result.base_score})"
                )
            if result.severity != v31.get("baseSeverity"):
                problems.append(f"metrics[{i}] baseSeverity should be {result.severity}")
    return problems
