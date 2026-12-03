"""Report renderers: console text, JSON, Markdown."""

import json

from .models import Report
from .urls import defang

ICON = {"critical": "[!!]", "high": "[! ]", "medium": "[~ ]", "low": "[. ]", "info": "[i ]"}


def to_json(r: Report) -> str:
    return json.dumps(r.to_dict(), indent=2, ensure_ascii=False)


def to_text(r: Report) -> str:
    e = r.email
    out = [
        "=" * 64,
        f" PhishTriage verdict: {r.verdict}   (risk score {r.score}/100)",
        "=" * 64,
        f" Subject : {e.subject}",
        f" From    : {e.from_display} <{e.from_addr}>",
        f" ReplyTo : {e.reply_to or '-'}",
        f" Date    : {e.date}",
        "",
        " Findings:",
    ]
    if not r.findings:
        out.append("   none")
    for f in r.findings:
        mitre = f" [{f.mitre}]" if f.mitre else ""
        out.append(f"   {ICON.get(f.severity, '')} {f.rule_id:<14} {f.title}{mitre}")
        out.append(f"        evidence: {f.evidence}")
    out += ["", " IOCs:"]
    out += [f"   url  {defang(u)}" for u in r.urls] or ["   (no urls)"]
    out += [f"   ip   {ip}" for ip in r.ips]
    out += [f"   file {a.filename}  sha256={a.sha256}" for a in e.attachments]
    out += ["", " Recommended actions:"]
    out += [f"   {i}. {a}" for i, a in enumerate(r.recommended_actions, 1)]
    return "\n".join(out)


def to_markdown(r: Report) -> str:
    e = r.email
    md = [
        f"# Phishing Triage Report — **{r.verdict}** ({r.score}/100)",
        "",
        "| Field | Value |", "|---|---|",
        f"| Subject | {e.subject} |",
        f"| From | {e.from_display} &lt;{e.from_addr}&gt; |",
        f"| Reply-To | {e.reply_to or '-'} |",
        f"| Return-Path | {e.return_path or '-'} |",
        f"| Date | {e.date} |",
        "",
        "## Findings",
        "",
        "| Severity | Rule | Finding | MITRE ATT&CK | Evidence |",
        "|---|---|---|---|---|",
    ]
    for f in r.findings:
        ev = f.evidence.replace("|", "\\|")
        md.append(f"| {f.severity.upper()} | {f.rule_id} | {f.title} | {f.mitre or '-'} | `{ev}` |")
    md += ["", "## Indicators of Compromise (defanged)", ""]
    md += [f"- URL: `{defang(u)}`" for u in r.urls]
    md += [f"- IP: `{ip}`" for ip in r.ips]
    md += [f"- File: `{a.filename}` — SHA256 `{a.sha256}`" for a in e.attachments]
    md += ["", "## Recommended Actions", ""]
    md += [f"{i}. {a}" for i, a in enumerate(r.recommended_actions, 1)]
    return "\n".join(md) + "\n"
