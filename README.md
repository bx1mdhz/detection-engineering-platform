# Detection Engineering Platform

Detection engineering posture platform: MITRE ATT&CK coverage, rule inventory and lifecycle, rule testing, false-positive tuning, log-source coverage, alert triage SLAs, Sigma/YARA adoption and suppression governance — with coverage gaps, SLA priorities, dashboard, history and reports.

By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --demo mixed
python cli.py --file my-config.txt --out report.md
python cli.py --text "mitre_coverage_tracked = false" --no-save
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Extra module: coverage.py

Prioritisation/analytics wired into the web report, the `/dashboard`
page, the CLI roadmap output and the Markdown report.

## Checks (51)

- [high] MITRE ATT&CK coverage is not tracked (coverage)
- [high] Under 70% of MITRE tactics have any detection (coverage)
- [medium] Under 40% of relevant MITRE techniques are covered (coverage)
- [medium] Coverage gaps are not prioritised by risk (coverage)
- [medium] Threat intel is not mapped to detections (coverage)
- [medium] No adversary emulation / purple-team input to coverage (coverage)
- [high] No central detection rule inventory (rules)
- [medium] Over 10% of rules have no owner (rules)
- [medium] Over 10% of rules have no description/runbook link (rules)
- [low] Sigma (portable rule format) is not used (rules)
- [low] No YARA rules for file/malware detection (rules)
- [low] No rule naming standard (rules)
- [medium] Over 5% duplicate/overlapping rules (rules)
- [high] Rules are not in version control (rules)
- [high] Rule changes get no peer review (rules)
- [high] Under 80% of rules have a passing test (testing)
- [medium] No atomic/red-team tests for detections (testing)
- [high] No CI pipeline validating rules before deploy (testing)
- [medium] No safe synthetic test data for rules (testing)
- [medium] No regression tests when log formats change (testing)
- [medium] Fewer than 2 purple-team exercises per year (testing)
- [high] False-positive rate over 20% (tuning)
- [medium] False positives reviewed less often than monthly (tuning)
- [high] Suppressions/allow-lists have no expiry date (tuning)
- [high] Suppressions need no approval (tuning)
- [medium] Allow-lists reviewed less often than quarterly (tuning)
- [medium] Over 50 alerts per analyst per day (tuning)
- [high] No log source inventory (logsources)
- [critical] Under 90% of critical log sources are ingested (logsources)
- [critical] EDR coverage under 95% of endpoints (logsources)
- [critical] Identity/IdP logs are not ingested (logsources)
- [high] Cloud audit logs are not ingested (logsources)
- [medium] DNS logs are not ingested (logsources)
- [medium] Email gateway logs are not ingested (logsources)
- [medium] Log retention under 90 days (logsources)
- [medium] Over 5% of logs fail parsing (logsources)
- [low] Log source time sync is not checked (logsources)
- [high] No alert triage SLA defined (triage)
- [high] Critical alert triage SLA over 1 hour (triage)
- [high] Mean time to detect over 24 hours (triage)
- [medium] Mean time to respond over 72 hours (triage)
- [medium] No documented escalation path (triage)
- [medium] No on-call rota for critical alerts (triage)
- [medium] Rules reviewed less often than every 180 days (lifecycle)
- [medium] Over 15% of rules never fired / are stale (lifecycle)
- [low] No rule deprecation process (lifecycle)
- [medium] No detection metrics dashboard (lifecycle)
- [medium] Incidents do not feed back into detections (lifecycle)
- [medium] No named detection engineering owner (governance)
- [medium] No exception/risk-acceptance register (governance)
- [high] Rule changes have no audit trail (governance)

## License

MIT — see [LICENSE](LICENSE).
