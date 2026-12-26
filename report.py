"""Markdown report rendering."""
from coverage import coverage_gaps, maturity_level, roadmap, sla_priority


def to_markdown(a):
    lines = [f"# {a['name']} — {a['score']}/100 (grade {a['grade']})", "",
             "Offline audit by KADIM Mohamed. Defensive use on your own systems only.", ""]
    if a.get("categories"):
        lines += ["## Category scores", ""]
        for k, v in sorted(a["categories"].items()):
            lines.append(f"- {k}: {v['score']}/100 ({v['failed']}/{v['total']} checks failed)")
        lines.append("")

    lines += ["## Coverage & maturity", "",
              f"- Maturity: {maturity_level(a['score'])}",
              f"- Weakest areas: {', '.join(coverage_gaps(a.get('categories', {}))) or 'none'}",
              ""]
    plan = sla_priority(a["findings"])
    if plan:
        lines += ["## Prioritised roadmap (with triage SLA)", ""]
        for item in plan:
            lines.append(f"- [{item['severity']}] {item['title']} "
                         f"(triage within {item['sla_hours']}h)")
        lines.append("")
    lines += ["## Findings", ""]
    if not a["findings"]:
        lines.append("No findings. Good job.")
    for f in a["findings"]:
        lines.append(f"- **[{f['severity']}] {f['title']}** ({f['category']}) — Fix: {f['fix']}")
        if f.get("evidence"):
            lines.append(f"  - Evidence: `{f['evidence']}`")
    return "\n".join(lines) + "\n"
