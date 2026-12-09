# Prioritization model

CVSS base score alone over-prioritizes: tens of thousands of CVEs are High or Critical, and only a small fraction are
ever exploited. `vulnkit triage` combines signals most teams already have.

## Inputs

| Signal | Source | Why it matters |
|---|---|---|
| CVSS base | NVD / vendor / `vulnkit cvss` | Worst-case technical severity |
| Known exploited | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Exploitation is confirmed in the wild |
| EPSS | [FIRST EPSS](https://www.first.org/epss/) | Probability of exploitation in the next 30 days |
| Exposure | Asset inventory | Internet-facing flaws are reachable by anyone |
| Asset criticality | Asset inventory / business owners | Impact if compromised |
| Compensating control | Verified by test | Reduces exploitability, never removes the finding |

## Rules (in `src/vulnkit/prioritize.py`)

| Priority | Condition (first match wins) | Default SLA |
|---|---|---|
| **P0** | KEV **and** (internet-facing or high-criticality); or CVSS ≥ 9 + internet-facing + EPSS ≥ 0.1 | 3 days |
| **P1** | KEV; or CVSS ≥ 9 + (internet-facing or high-criticality); or CVSS ≥ 7 + EPSS ≥ 0.5 | 14 days |
| **P2** | CVSS ≥ 7; or CVSS ≥ 4 + internet-facing + EPSS ≥ 0.1 | 30 days |
| **P3** | Everything else | 90 days |

A verified compensating control lowers P0/P1 by one level, except for KEV entries.
"No fix available" does not extend the SLA: it switches the work to mitigation (virtual patch, isolation, disable).

## Tuning

SLAs and thresholds are constants at the top of the module. Adjust them to your policy and write the change down:
the point is a defensible, consistent rule that engineers can predict.

## Known limitations

* EPSS and KEV are inputs you download and pass in; the tool makes no network calls.
* Reachability (is the vulnerable function actually called?) is not modelled. Add it as a field if your scanner
  provides it.
* The model is a starting point. Measure outcomes (time-to-remediate by priority, SLA breach rate) and iterate.
