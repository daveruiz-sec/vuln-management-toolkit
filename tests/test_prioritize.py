from pathlib import Path

from vulnkit import prioritize as p

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def v(**kw):
    return p.Vulnerability(id="x", **kw)


def test_kev_on_internet_facing_is_p0():
    assert p.prioritize(v(cvss_score=5.0, kev=True, exposure="internet")).level == "P0"


def test_kev_internal_low_criticality_is_p1():
    assert p.prioritize(v(cvss_score=5.0, kev=True, criticality="low")).level == "P1"


def test_critical_cvss_internal_medium_asset_is_p2_not_p0():
    assert p.prioritize(v(cvss_score=9.8)).level == "P2"


def test_cvss_from_vector_when_score_missing():
    result = p.prioritize(
        v(cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", exposure="internet", epss=0.5)
    )
    assert result.level == "P0"


def test_compensating_control_lowers_but_never_for_kev():
    assert p.prioritize(v(cvss_score=9.8, criticality="high", compensating_control=True)).level == "P2"
    assert (
        p.prioritize(v(cvss_score=9.8, kev=True, exposure="internet", compensating_control=True)).level
        == "P0"
    )


def test_sla_matches_level():
    for level, days in p.SLA_DAYS.items():
        assert days > 0, level
    assert p.prioritize(v(cvss_score=2.0)).sla_days == p.SLA_DAYS["P3"]


def test_feeds_enrich_and_sort():
    kev = p.load_kev((EXAMPLES / "kev-sample.json").read_text())
    epss = p.load_epss((EXAMPLES / "epss-sample.csv").read_text())
    vulns = p.vulnerabilities_from_json((EXAMPLES / "findings.json").read_text())
    results = p.prioritize_all(vulns, kev, epss)
    assert results[0].vuln.id == "VULN-001" and results[0].level == "P0"
    assert [r.level for r in results] == sorted(r.level for r in results)
    assert "no fix available" in " ".join(next(r for r in results if r.vuln.id == "VULN-005").reasons)


def test_markdown_table_has_a_row_per_finding():
    vulns = p.vulnerabilities_from_json((EXAMPLES / "findings.json").read_text())
    assert len(p.to_markdown(p.prioritize_all(vulns)).splitlines()) == len(vulns) + 2
