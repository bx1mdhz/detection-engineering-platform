"""Detection Engineering Platform — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re

SEVERITY_POINTS = {"critical": 20, "high": 12, "medium": 6, "low": 2, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Each rule: id, title, severity, category, kind, key, values, good, fix.
# kind: eq / contains / missing / lt / gt (see _triggered).
RULES = [
    {'id': 'mitre-coverage-untracked', 'title': 'MITRE ATT&CK coverage is not tracked', 'severity': 'high', 'category': 'coverage', 'kind': 'eq', 'key': 'mitre_coverage_tracked', 'values': ['false'], 'good': 'true', 'fix': 'Map every rule to ATT&CK and review the coverage heatmap monthly.'},
    {'id': 'mitre-tactics-low', 'title': 'Under 70% of MITRE tactics have any detection', 'severity': 'high', 'category': 'coverage', 'kind': 'lt', 'key': 'mitre_tactics_covered_percent', 'values': ['70'], 'good': '85', 'fix': 'Close whole-tactic gaps first (e.g. exfiltration, impact).'},
    {'id': 'mitre-techniques-low', 'title': 'Under 40% of relevant MITRE techniques are covered', 'severity': 'medium', 'category': 'coverage', 'kind': 'lt', 'key': 'mitre_techniques_covered_percent', 'values': ['40'], 'good': '55', 'fix': 'Prioritise techniques your threat intel says target your sector.'},
    {'id': 'coverage-gaps-unprioritised', 'title': 'Coverage gaps are not prioritised by risk', 'severity': 'medium', 'category': 'coverage', 'kind': 'eq', 'key': 'coverage_gaps_prioritised', 'values': ['false'], 'good': 'true', 'fix': 'Rank gaps by likelihood x impact and schedule the top ones.'},
    {'id': 'threat-intel-unmapped', 'title': 'Threat intel is not mapped to detections', 'severity': 'medium', 'category': 'coverage', 'kind': 'eq', 'key': 'threat_intel_mapped_to_detections', 'values': ['false'], 'good': 'true', 'fix': 'Turn intel reports into rules or explicit accepted gaps.'},
    {'id': 'no-adversary-emulation', 'title': 'No adversary emulation / purple-team input to coverage', 'severity': 'medium', 'category': 'coverage', 'kind': 'eq', 'key': 'adversary_emulation_used', 'values': ['false'], 'good': 'true', 'fix': 'Validate coverage with emulation, not just rule counts.'},
    {'id': 'no-rule-inventory', 'title': 'No central detection rule inventory', 'severity': 'high', 'category': 'rules', 'kind': 'eq', 'key': 'rule_inventory_central', 'values': ['false'], 'good': 'true', 'fix': 'Keep one inventory: rule, owner, source, ATT&CK, last tested.'},
    {'id': 'rules-without-owner', 'title': 'Over 10% of rules have no owner', 'severity': 'medium', 'category': 'rules', 'kind': 'gt', 'key': 'rules_without_owner_percent', 'values': ['10'], 'good': '5', 'fix': 'Assign an owner to every rule; orphan rules rot silently.'},
    {'id': 'rules-without-description', 'title': 'Over 10% of rules have no description/runbook link', 'severity': 'medium', 'category': 'rules', 'kind': 'gt', 'key': 'rules_without_description_percent', 'values': ['10'], 'good': '2', 'fix': 'Require description + triage steps in every rule.'},
    {'id': 'sigma-not-adopted', 'title': 'Sigma (portable rule format) is not used', 'severity': 'low', 'category': 'rules', 'kind': 'eq', 'key': 'sigma_format_adopted', 'values': ['false'], 'good': 'true', 'fix': 'Write rules in Sigma where possible for portability and review.'},
    {'id': 'yara-not-used', 'title': 'No YARA rules for file/malware detection', 'severity': 'low', 'category': 'rules', 'kind': 'eq', 'key': 'yara_rules_used', 'values': ['false'], 'good': 'true', 'fix': 'Maintain YARA rules for malware families you actually see.'},
    {'id': 'no-naming-standard', 'title': 'No rule naming standard', 'severity': 'low', 'category': 'rules', 'kind': 'eq', 'key': 'rule_naming_standard', 'values': ['false'], 'good': 'true', 'fix': 'Name rules by source + behaviour so analysts can triage fast.'},
    {'id': 'duplicate-rules', 'title': 'Over 5% duplicate/overlapping rules', 'severity': 'medium', 'category': 'rules', 'kind': 'gt', 'key': 'duplicate_rules_percent', 'values': ['5'], 'good': '1', 'fix': 'Merge duplicates; double alerts waste triage time.'},
    {'id': 'rules-not-in-vcs', 'title': 'Rules are not in version control', 'severity': 'high', 'category': 'rules', 'kind': 'eq', 'key': 'rules_in_version_control', 'values': ['false'], 'good': 'true', 'fix': 'Detection-as-code: rules in git with history and rollback.'},
    {'id': 'no-rule-review', 'title': 'Rule changes get no peer review', 'severity': 'high', 'category': 'rules', 'kind': 'eq', 'key': 'rule_change_peer_review', 'values': ['false'], 'good': 'true', 'fix': 'Require a second pair of eyes before a rule goes live.'},
    {'id': 'rules-tested-low', 'title': 'Under 80% of rules have a passing test', 'severity': 'high', 'category': 'testing', 'kind': 'lt', 'key': 'rules_tested_percent', 'values': ['80'], 'good': '95', 'fix': 'Every rule needs a test event that proves it fires.'},
    {'id': 'no-atomic-tests', 'title': 'No atomic/red-team tests for detections', 'severity': 'medium', 'category': 'testing', 'kind': 'eq', 'key': 'atomic_tests_used', 'values': ['false'], 'good': 'true', 'fix': 'Run Atomic Red Team style tests against key techniques.'},
    {'id': 'no-detection-ci', 'title': 'No CI pipeline validating rules before deploy', 'severity': 'high', 'category': 'testing', 'kind': 'eq', 'key': 'detection_as_code_ci', 'values': ['false'], 'good': 'true', 'fix': 'Lint, unit-test and dry-run rules in CI before production.'},
    {'id': 'no-synthetic-test-data', 'title': 'No safe synthetic test data for rules', 'severity': 'medium', 'category': 'testing', 'kind': 'eq', 'key': 'synthetic_test_data_available', 'values': ['false'], 'good': 'true', 'fix': 'Keep safe sample events so rules can be tested anytime.'},
    {'id': 'no-regression-tests', 'title': 'No regression tests when log formats change', 'severity': 'medium', 'category': 'testing', 'kind': 'eq', 'key': 'regression_tests_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Regression-test rules after parser/source changes.'},
    {'id': 'purple-team-rare', 'title': 'Fewer than 2 purple-team exercises per year', 'severity': 'medium', 'category': 'testing', 'kind': 'lt', 'key': 'purple_team_exercises_per_year', 'values': ['2'], 'good': '4', 'fix': 'Exercise detections with attackers at least quarterly.'},
    {'id': 'false-positive-rate-high', 'title': 'False-positive rate over 20%', 'severity': 'high', 'category': 'tuning', 'kind': 'gt', 'key': 'false_positive_rate_percent', 'values': ['20'], 'good': '8', 'fix': 'Tune or retire noisy rules; alert fatigue hides real attacks.'},
    {'id': 'fp-review-rare', 'title': 'False positives reviewed less often than monthly', 'severity': 'medium', 'category': 'tuning', 'kind': 'gt', 'key': 'fp_review_cadence_days', 'values': ['30'], 'good': '14', 'fix': 'Review top noisy rules every two weeks.'},
    {'id': 'suppressions-no-expiry', 'title': 'Suppressions/allow-lists have no expiry date', 'severity': 'high', 'category': 'tuning', 'kind': 'eq', 'key': 'suppressions_have_expiry', 'values': ['false'], 'good': 'true', 'fix': 'Every suppression expires and must be re-justified.'},
    {'id': 'suppressions-unapproved', 'title': 'Suppressions need no approval', 'severity': 'high', 'category': 'tuning', 'kind': 'eq', 'key': 'suppression_approval_required', 'values': ['false'], 'good': 'true', 'fix': 'Require approval + ticket for suppressions.'},
    {'id': 'allowlist-review-rare', 'title': 'Allow-lists reviewed less often than quarterly', 'severity': 'medium', 'category': 'tuning', 'kind': 'gt', 'key': 'allowlist_review_cadence_days', 'values': ['90'], 'good': '30', 'fix': 'Review allow-lists monthly; stale entries become blind spots.'},
    {'id': 'alert-volume-high', 'title': 'Over 50 alerts per analyst per day', 'severity': 'medium', 'category': 'tuning', 'kind': 'gt', 'key': 'alerts_per_analyst_per_day', 'values': ['50'], 'good': '25', 'fix': 'Cut volume with tuning/automation before analysts burn out.'},
    {'id': 'no-log-source-inventory', 'title': 'No log source inventory', 'severity': 'high', 'category': 'logsources', 'kind': 'eq', 'key': 'log_source_inventory', 'values': ['false'], 'good': 'true', 'fix': 'Inventory every source, owner, format and retention.'},
    {'id': 'critical-sources-low', 'title': 'Under 90% of critical log sources are ingested', 'severity': 'critical', 'category': 'logsources', 'kind': 'lt', 'key': 'critical_log_sources_ingested_percent', 'values': ['90'], 'good': '98', 'fix': 'Ingest identity, EDR, email, DNS and cloud audit logs first.'},
    {'id': 'edr-coverage-low', 'title': 'EDR coverage under 95% of endpoints', 'severity': 'critical', 'category': 'logsources', 'kind': 'lt', 'key': 'edr_coverage_percent', 'values': ['95'], 'good': '99', 'fix': 'Chase unmanaged endpoints; attackers live where EDR is absent.'},
    {'id': 'identity-logs-missing', 'title': 'Identity/IdP logs are not ingested', 'severity': 'critical', 'category': 'logsources', 'kind': 'eq', 'key': 'identity_logs_ingested', 'values': ['false'], 'good': 'true', 'fix': 'Ingest IdP sign-in and directory-change logs.'},
    {'id': 'cloud-logs-missing', 'title': 'Cloud audit logs are not ingested', 'severity': 'high', 'category': 'logsources', 'kind': 'eq', 'key': 'cloud_audit_logs_ingested', 'values': ['false'], 'good': 'true', 'fix': 'Ingest cloud control-plane audit logs from every account.'},
    {'id': 'dns-logs-missing', 'title': 'DNS logs are not ingested', 'severity': 'medium', 'category': 'logsources', 'kind': 'eq', 'key': 'dns_logs_ingested', 'values': ['false'], 'good': 'true', 'fix': 'Ingest DNS query logs for C2/exfiltration detection.'},
    {'id': 'email-logs-missing', 'title': 'Email gateway logs are not ingested', 'severity': 'medium', 'category': 'logsources', 'kind': 'eq', 'key': 'email_logs_ingested', 'values': ['false'], 'good': 'true', 'fix': 'Ingest email delivery/attachment logs for phishing triage.'},
    {'id': 'log-retention-short', 'title': 'Log retention under 90 days', 'severity': 'medium', 'category': 'logsources', 'kind': 'lt', 'key': 'log_retention_days', 'values': ['90'], 'good': '180', 'fix': 'Keep at least 90-180 days hot/warm for investigations.'},
    {'id': 'parsing-errors-high', 'title': 'Over 5% of logs fail parsing', 'severity': 'medium', 'category': 'logsources', 'kind': 'gt', 'key': 'log_parsing_error_percent', 'values': ['5'], 'good': '1', 'fix': 'Fix parsers; unparsed logs are invisible to rules.'},
    {'id': 'time-sync-unchecked', 'title': 'Log source time sync is not checked', 'severity': 'low', 'category': 'logsources', 'kind': 'eq', 'key': 'log_time_sync_checked', 'values': ['false'], 'good': 'true', 'fix': 'Monitor clock drift; bad timestamps break correlation.'},
    {'id': 'no-triage-sla', 'title': 'No alert triage SLA defined', 'severity': 'high', 'category': 'triage', 'kind': 'eq', 'key': 'triage_sla_defined', 'values': ['false'], 'good': 'true', 'fix': 'Define triage SLAs by severity and measure them.'},
    {'id': 'critical-sla-slow', 'title': 'Critical alert triage SLA over 1 hour', 'severity': 'high', 'category': 'triage', 'kind': 'gt', 'key': 'critical_triage_sla_hours', 'values': ['1'], 'good': '1', 'fix': 'Critical alerts should be triaged within the hour, 24/7.'},
    {'id': 'mttd-slow', 'title': 'Mean time to detect over 24 hours', 'severity': 'high', 'category': 'triage', 'kind': 'gt', 'key': 'mean_time_to_detect_hours', 'values': ['24'], 'good': '4', 'fix': 'Measure MTTD and attack the slowest detection paths.'},
    {'id': 'mttr-slow', 'title': 'Mean time to respond over 72 hours', 'severity': 'medium', 'category': 'triage', 'kind': 'gt', 'key': 'mean_time_to_respond_hours', 'values': ['72'], 'good': '24', 'fix': 'Pre-approve containment steps to cut response time.'},
    {'id': 'no-escalation-path', 'title': 'No documented escalation path', 'severity': 'medium', 'category': 'triage', 'kind': 'eq', 'key': 'escalation_path_documented', 'values': ['false'], 'good': 'true', 'fix': 'Document who gets called, when, with phone numbers.'},
    {'id': 'no-on-call', 'title': 'No on-call rota for critical alerts', 'severity': 'medium', 'category': 'triage', 'kind': 'eq', 'key': 'on_call_rota', 'values': ['false'], 'good': 'true', 'fix': 'Staff an on-call rota; attackers work weekends.'},
    {'id': 'rule-review-rare', 'title': 'Rules reviewed less often than every 180 days', 'severity': 'medium', 'category': 'lifecycle', 'kind': 'gt', 'key': 'rule_review_cadence_days', 'values': ['180'], 'good': '90', 'fix': 'Review every rule at least quarterly for relevance.'},
    {'id': 'stale-rules-high', 'title': 'Over 15% of rules never fired / are stale', 'severity': 'medium', 'category': 'lifecycle', 'kind': 'gt', 'key': 'stale_rules_percent', 'values': ['15'], 'good': '5', 'fix': 'Test, tune or retire stale rules; silence may mean broken.'},
    {'id': 'no-deprecation-process', 'title': 'No rule deprecation process', 'severity': 'low', 'category': 'lifecycle', 'kind': 'eq', 'key': 'rule_deprecation_process', 'values': ['false'], 'good': 'true', 'fix': 'Retire rules formally so coverage loss is a decision.'},
    {'id': 'no-metrics-dashboard', 'title': 'No detection metrics dashboard', 'severity': 'medium', 'category': 'lifecycle', 'kind': 'eq', 'key': 'detection_metrics_dashboard', 'values': ['false'], 'good': 'true', 'fix': 'Show coverage, FP rate, MTTD/MTTR and SLA compliance.'},
    {'id': 'no-post-incident-review', 'title': 'Incidents do not feed back into detections', 'severity': 'medium', 'category': 'lifecycle', 'kind': 'eq', 'key': 'post_incident_detection_review', 'values': ['false'], 'good': 'true', 'fix': 'Every incident ends with: what rule would have caught this?'},
    {'id': 'no-detection-owner', 'title': 'No named detection engineering owner', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'detection_owner_named', 'values': ['false'], 'good': 'true', 'fix': 'Name an owner accountable for coverage and quality.'},
    {'id': 'no-exception-register', 'title': 'No exception/risk-acceptance register', 'severity': 'medium', 'category': 'governance', 'kind': 'eq', 'key': 'exception_register', 'values': ['false'], 'good': 'true', 'fix': 'Record accepted blind spots with owner and expiry.'},
    {'id': 'no-change-audit-trail', 'title': 'Rule changes have no audit trail', 'severity': 'high', 'category': 'governance', 'kind': 'eq', 'key': 'rule_change_audit_trail', 'values': ['false'], 'good': 'true', 'fix': 'Log who changed which rule, when, and why.'},
]


def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-", "_")


def redact(text):
    """Redact secret-looking values from evidence text."""
    if not text:
        return ""
    out = str(text)
    out = re.sub(
        r"(?i)\b([\w-]*(?:password|passwd|private_?key|preshared_?key|secret|"
        r"cookie|token|api_?key|credential|basic_auth)[\w-]*)\s*[=:]\s*\S+",
        r"\1=[REDACTED]", out)
    out = re.sub(r"[A-Za-z0-9+/]{40,}={0,2}", "[REDACTED]", out)
    return " ".join(out.split())[:220]


def parse(text):
    """Parse 'key = value' / 'key: value' / 'key value' lines into a dict."""
    data = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            continue
        line = line.split(" #", 1)[0].split(" ;", 1)[0].strip()
        if "=" in line:
            k, v = line.split("=", 1)
        elif ":" in line and "://" not in line:
            k, v = line.split(":", 1)
        else:
            parts = line.split(None, 1)
            k = parts[0]
            v = parts[1] if len(parts) > 1 else ""
        k = canon(k)
        v = v.strip().strip(",").strip('"').strip("'")
        if k:
            data.setdefault(k, []).append(v)
    return data


def _num(v):
    m = re.search(r"-?\d+(\.\d+)?", str(v).replace(",", ""))
    return float(m.group()) if m else None


def _triggered(rule, data):
    vals = data.get(canon(rule["key"]), [])
    kind = rule["kind"]
    targets = [str(t).lower() for t in rule["values"]]
    if kind == "missing":
        return not vals
    if kind == "missing_or_empty":
        return (not vals) or all(not v.strip() for v in vals)
    if kind == "present":
        return bool(vals)
    if kind == "duplicate":
        return len(vals) > 1
    if not vals:
        return False
    low = [v.lower().strip().strip('"').strip("'") for v in vals]
    if kind == "eq":
        return any(v in targets for v in low)
    if kind == "contains":
        return any(t in v for v in low for t in targets)
    if kind == "notin_contains":
        return not any(t in v for v in low for t in targets)
    if kind in ("lt", "gt"):
        lim = float(targets[0])
        for v in vals:
            n = _num(v)
            if n is None:
                continue
            if kind == "lt" and n < lim:
                return True
            if kind == "gt" and n > lim:
                return True
        return False
    return False


def audit_text(text, name="Audit"):
    """Audit config/posture text and return score, grade and findings."""
    text = text or ""
    data = parse(text)
    findings = []
    for rule in RULES:
        if _triggered(rule, data):
            vals = data.get(canon(rule["key"]), [])
            ev = f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id": rule["id"], "title": rule["title"],
                             "severity": rule["severity"], "category": rule["category"],
                             "fix": rule["fix"], "evidence": redact(ev)})
    if not text.strip():
        findings.append({"id": "empty-input", "title": "Empty input", "severity": "info",
                         "category": "input",
                         "fix": "Paste a config / answers to audit.", "evidence": ""})
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    score = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    cats = {}
    for rule in RULES:
        cats.setdefault(rule["category"], {"total": 0, "failed": 0})
    for rule in RULES:
        cats[rule["category"]]["total"] += 1
    for f in findings:
        if f["category"] in cats:
            cats[f["category"]]["failed"] += 1
    for c in cats.values():
        c["score"] = round(100 * (c["total"] - c["failed"]) / c["total"]) if c["total"] else 100
    return {"name": name or "Audit", "score": score, "grade": grade,
            "findings": findings, "categories": cats,
            "summary": {"keys_found": len(data), "rules_checked": len(RULES),
                        "findings": len(findings)}}
