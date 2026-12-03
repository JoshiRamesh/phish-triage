"""Main pipeline: parse -> analyse -> score -> verdict."""

from typing import List

from . import attachments, content, enrich, headers, urls
from .models import Finding, ParsedEmail, Report
from .parser import parse_file

THRESHOLDS = [(80, "MALICIOUS"), (40, "SUSPICIOUS"), (0, "LIKELY SAFE")]


def verdict_for(score: int) -> str:
    for limit, label in THRESHOLDS:
        if score >= limit:
            return label
    return "LIKELY SAFE"


def recommendations(verdict: str, findings: List[Finding]) -> List[str]:
    cats = {f.category for f in findings}
    if verdict == "LIKELY SAFE":
        return ["No action needed. Close ticket as false positive / benign.",
                "Reply to reporter thanking them for reporting."]
    acts = [
        "Escalate to SOC L2 / Incident Response with this report attached.",
        "Search mail gateway for other recipients of the same sender/subject and purge.",
        "Block sender address/domain at the email gateway.",
    ]
    if "url" in cats:
        acts.append("Block listed URLs/domains on web proxy and DNS filter.")
        acts.append("Check proxy logs: did any user click the link? If yes, reset their password and revoke sessions.")
    if "attachment" in cats:
        acts.append("Block attachment SHA256 hashes in EDR; check if any host executed the file.")
    if verdict == "MALICIOUS":
        acts.append("Raise incident ticket and notify affected users with an awareness message.")
    return acts


def analyse_email(pe: ParsedEmail, enrich_ti: bool = True) -> Report:
    found_urls, url_findings = urls.analyse(pe.text_body, pe.html_body)
    ips = headers.extract_ips(pe.received)

    findings: List[Finding] = []
    findings += headers.analyse(pe)
    findings += url_findings
    findings += attachments.analyse(pe.attachments)
    findings += content.analyse(pe.subject, pe.text_body, pe.html_body)
    if enrich_ti:
        findings += enrich.virustotal(found_urls, pe.attachments)
        findings += enrich.abuseipdb(ips)

    score = min(100, sum(f.weight for f in findings))
    verdict = verdict_for(score)
    findings.sort(key=lambda f: f.weight, reverse=True)
    return Report(pe, findings, found_urls, ips, score, verdict,
                  recommendations(verdict, findings))


def analyse_path(path, enrich_ti: bool = True) -> Report:
    return analyse_email(parse_file(path), enrich_ti)
