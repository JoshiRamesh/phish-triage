"""Optional threat-intelligence enrichment (VirusTotal, AbuseIPDB).

Runs only when API keys are set as environment variables:
    VT_API_KEY, ABUSEIPDB_API_KEY
Never hard-code keys in the repository.
"""

import base64
import json
import os
import urllib.request
from typing import List

from .models import Attachment, Finding

TIMEOUT = 10


def _get(url: str, headers: dict) -> dict:
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return json.loads(r.read().decode())


def virustotal(urls: List[str], attachments: List[Attachment]) -> List[Finding]:
    key = os.getenv("VT_API_KEY")
    if not key:
        return []
    f: List[Finding] = []
    h = {"x-apikey": key}
    targets = [("urls", base64.urlsafe_b64encode(u.encode()).decode().strip("="), u) for u in urls[:4]]
    targets += [("files", a.sha256, a.filename) for a in attachments[:4]]
    for kind, ident, label in targets:
        try:
            data = _get(f"https://www.virustotal.com/api/v3/{kind}/{ident}", h)
            stats = data["data"]["attributes"]["last_analysis_stats"]
            mal = stats.get("malicious", 0)
            if mal:
                sev = "critical" if mal >= 5 else "high"
                f.append(Finding("TI-VT", "VirusTotal detections", sev, "enrichment",
                                 f"{label}: {mal} engines flagged malicious"))
        except Exception as exc:  # network errors, 404 = unknown, quota
            f.append(Finding("TI-VT-ERR", "VirusTotal lookup skipped", "info",
                             "enrichment", f"{label}: {type(exc).__name__}"))
    return f


def abuseipdb(ips: List[str]) -> List[Finding]:
    key = os.getenv("ABUSEIPDB_API_KEY")
    if not key:
        return []
    f: List[Finding] = []
    for ip in ips[:5]:
        try:
            data = _get(f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90",
                        {"Key": key, "Accept": "application/json"})
            score = data["data"]["abuseConfidenceScore"]
            if score >= 25:
                sev = "high" if score >= 75 else "medium"
                f.append(Finding("TI-ABUSE", "Sender IP has abuse reports", sev,
                                 "enrichment", f"{ip}: abuse score {score}%"))
        except Exception as exc:
            f.append(Finding("TI-ABUSE-ERR", "AbuseIPDB lookup skipped", "info",
                             "enrichment", f"{ip}: {type(exc).__name__}"))
    return f
