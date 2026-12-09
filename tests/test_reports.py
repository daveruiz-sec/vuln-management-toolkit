import json
from pathlib import Path

import pytest

from vulnkit import cve_record, sbom, snyk
from vulnkit.cli import main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def test_snyk_dedupes_dependency_paths():
    summary = snyk.summarize(snyk.load((EXAMPLES / "snyk-report.json").read_text()))
    assert summary["total"] == 3  # one issue appears twice via two dependency paths
    assert summary["by_severity"] == {"critical": 1, "high": 1, "medium": 1, "low": 0}
    assert summary["fixable"] == 2
    assert summary["items"][0]["severity"] == "critical"


def test_snyk_accepts_list_of_projects_and_empty():
    one = json.loads((EXAMPLES / "snyk-report.json").read_text())
    assert snyk.summarize(snyk.load(json.dumps([one, {"vulnerabilities": []}])))["total"] == 3
    assert snyk.summarize(snyk.load("{}"))["total"] == 0


def test_sbom_summary_finds_quality_problems():
    summary = sbom.summarize((EXAMPLES / "sbom-cyclonedx.json").read_text())
    assert summary["component_count"] == 5
    assert summary["problems"]["missing_version"] == ["no-version-lib"]
    assert summary["problems"]["duplicates"] == ["parser-x@0.9.1"]
    assert summary["licenses"]["MIT"] == 1


def test_sbom_rejects_other_formats():
    with pytest.raises(ValueError, match="CycloneDX"):
        sbom.summarize('{"spdxVersion": "SPDX-2.3"}')


def test_example_cve_record_is_valid():
    assert cve_record.validate((EXAMPLES / "cve-record-example.json").read_text()) == []


def _record():
    return json.loads((EXAMPLES / "cve-record-example.json").read_text())


def test_cve_record_detects_problems():
    record = _record()
    record["cveMetadata"]["cveId"] = "CVE-99-1"
    record["containers"]["cna"]["descriptions"] = []
    record["containers"]["cna"]["references"][0]["url"] = "ftp://x"
    problems = " | ".join(cve_record.validate(json.dumps(record)))
    assert "cveId" in problems and "English description" in problems and "http(s)" in problems


def test_cve_record_detects_wrong_cvss_score():
    record = _record()
    record["containers"]["cna"]["metrics"][0]["cvssV3_1"]["baseScore"] = 9.9
    assert any("does not match vector" in p for p in cve_record.validate(json.dumps(record)))


def test_cve_record_invalid_json():
    assert cve_record.validate("{")[0].startswith("invalid JSON")


def test_cli_commands(capsys):
    assert main(["cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"]) == 0
    assert "9.8 CRITICAL" in capsys.readouterr().out
    assert main(["cvss", "nonsense"]) == 2
    assert main(["snyk", str(EXAMPLES / "snyk-report.json")]) == 0
    assert main(["sbom", str(EXAMPLES / "sbom-cyclonedx.json")]) == 0
    assert main(["cve-check", str(EXAMPLES / "cve-record-example.json")]) == 0
    assert main(["triage", str(EXAMPLES / "findings.json"), "--kev", str(EXAMPLES / "kev-sample.json")]) == 0
