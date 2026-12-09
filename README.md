# vulnkit: vulnerability management toolkit

[![CI](https://github.com/daveruiz-sec/vuln-management-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/daveruiz-sec/vuln-management-toolkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)

Small, dependency-free tools and templates for the unglamorous half of vulnerability management: deciding **what to
fix first**, summarizing scanner output, and **publishing and disclosing** vulnerabilities properly.

* **CVSS 3.1 calculator**, verified against published scores (Log4Shell 10.0, Heartbleed 7.5, ...)
* **Risk-based prioritization**: CVSS + CISA KEV + EPSS + exposure + asset criticality → P0–P3 with SLAs and reasons
* **Snyk report summarizer** (`snyk test --json`): dedupes dependency paths, fixable percentage, top packages
* **CycloneDX SBOM summarizer**: components, licenses, missing versions/purls, duplicates
* **CVE Record Format 5.x** example and validator, cross-checked against the official CVE JSON schema
* **Disclosure templates**: `SECURITY.md`, `security.txt` (RFC 9116), advisory, vendor notification, risk acceptance

No network calls, no credentials. You bring the data files.

## Install and use

```bash
pip install -e .            # or: python -m vulnkit ...

vulnkit cvss CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H
# 10.0 CRITICAL (impact 6.0, exploitability 3.9)

vulnkit triage examples/findings.json --kev examples/kev-sample.json --epss examples/epss-sample.csv
vulnkit snyk   examples/snyk-report.json
vulnkit sbom   examples/sbom-cyclonedx.json
vulnkit cve-check examples/cve-record-example.json
```

### Example: prioritization output

| Priority | SLA | ID | CVE | Asset | Why |
|---|---|---|---|---|---|
| P0 | 3d | VULN-001 | CVE-2021-44228 | public-api-gateway | CVSS 10.0; known exploited (CISA KEV); EPSS 0.97; internet-facing; high-criticality asset |
| P1 | 14d | VULN-005 | CVE-2023-0004 | legacy-batch | CVSS 8.1; EPSS 0.60; no fix available: track mitigation, do not just wait |
| P2 | 30d | VULN-003 | CVE-2023-0002 | build-runner | CVSS 9.8; high-criticality asset; lowered one level: compensating control verified |

A 9.8 on an internal build runner with a verified control can wait a month; a 10.0 that is actively exploited on the
public API gateway is a three-day problem. See [the model](docs/prioritization-model.md) and tune it to your policy.

## Repository map

| Path | Contents |
|---|---|
| `src/vulnkit/` | `cvss.py`, `prioritize.py`, `snyk.py`, `sbom.py`, `cve_record.py`, `cli.py` |
| `examples/` | Synthetic findings, KEV/EPSS samples, Snyk report, SBOM, CVE record (`CVE-2099-0001`, fictional) |
| `templates/` | Disclosure policy and advisory templates |
| `docs/` | [Prioritization model](docs/prioritization-model.md), [CVE publishing workflow](docs/cve-publishing-workflow.md) |
| `scripts/validate_cve_schema.py` | Optional validation against the official JSON schema |

## Development

```bash
pip install -e ".[dev]"
ruff check . && pytest
```

All example data is synthetic. Do not commit real scan output, asset names or customer data (`data/` and
`reports/` are git-ignored).

## License

[MIT](LICENSE)
