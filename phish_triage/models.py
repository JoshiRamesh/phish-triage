"""Data models shared across the analyzer."""

from dataclasses import dataclass, field, asdict
from typing import List, Optional

# Severity -> score weight. A higher total score means a more likely phish.
SEVERITY_WEIGHT = {"info": 0, "low": 5, "medium": 15, "high": 30, "critical": 50}


@dataclass
class Finding:
    """One suspicious indicator found in an email."""

    rule_id: str          # e.g. "HDR-001"
    title: str            # short human-readable title
    severity: str         # info | low | medium | high | critical
    category: str         # header | url | attachment | content | enrichment
    evidence: str         # what exactly triggered the rule
    mitre: Optional[str] = None  # MITRE ATT&CK technique ID

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHT.get(self.severity, 0)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["weight"] = self.weight
        return d


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str


@dataclass
class ParsedEmail:
    subject: str = ""
    from_addr: str = ""
    from_display: str = ""
    reply_to: str = ""
    return_path: str = ""
    to: str = ""
    date: str = ""
    message_id: str = ""
    auth_results: List[str] = field(default_factory=list)
    received_spf: List[str] = field(default_factory=list)
    received: List[str] = field(default_factory=list)
    text_body: str = ""
    html_body: str = ""
    attachments: List[Attachment] = field(default_factory=list)


@dataclass
class Report:
    email: ParsedEmail
    findings: List[Finding]
    urls: List[str]
    ips: List[str]
    score: int
    verdict: str
    recommended_actions: List[str]

    def to_dict(self) -> dict:
        e = self.email
        return {
            "summary": {
                "subject": e.subject,
                "from": f"{e.from_display} <{e.from_addr}>".strip(),
                "reply_to": e.reply_to,
                "return_path": e.return_path,
                "to": e.to,
                "date": e.date,
                "message_id": e.message_id,
            },
            "verdict": self.verdict,
            "score": self.score,
            "findings": [f.to_dict() for f in self.findings],
            "iocs": {
                "urls": self.urls,
                "ips": self.ips,
                "attachments": [asdict(a) for a in e.attachments],
            },
            "mitre_techniques": sorted({f.mitre for f in self.findings if f.mitre}),
            "recommended_actions": self.recommended_actions,
        }
