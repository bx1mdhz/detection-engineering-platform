"""Coverage analytics for the Detection Engineering Platform.

Pure functions over audit results (findings / categories / history) —
no I/O, so they are easy to unit-test and reuse in app, CLI and reports.
"""
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SLA_HOURS = {"critical": 1, "high": 4, "medium": 24, "low": 72, "info": 168}


def roadmap(findings):
    """Prioritised fix list: critical first, grouped by category."""
    return sorted(findings, key=lambda f: (SEV_RANK.get(f["severity"], 9),
                                           f["category"], f["id"]))


def sla_priority(findings):
    """Roadmap items annotated with a triage SLA in hours."""
    return [{**f, "sla_hours": SLA_HOURS.get(f["severity"], 168)}
            for f in roadmap(findings)]


def coverage_gaps(categories, threshold=70):
    """Category names scoring below threshold, weakest first."""
    weak = [(name, v["score"]) for name, v in categories.items()
            if v["score"] < threshold]
    return [name for name, _ in sorted(weak, key=lambda kv: kv[1])]


def maturity_level(score):
    """Map a 0-100 score to a detection-engineering maturity band."""
    if score >= 90:
        return "Optimising"
    if score >= 75:
        return "Managed"
    if score >= 60:
        return "Defined"
    if score >= 40:
        return "Developing"
    return "Initial"


def trend(audits):
    """audits newest-first -> chronological score list + delta."""
    scores = [a["score"] for a in reversed(audits)]
    delta = (scores[-1] - scores[0]) if len(scores) > 1 else 0
    return {"scores": scores, "delta": delta, "count": len(scores),
            "best": max(scores) if scores else None,
            "worst": min(scores) if scores else None}


def weakest_categories(categories, n=3):
    return sorted(categories.items(), key=lambda kv: kv[1]["score"])[:n]
