"""Header analysis: SPF / DKIM / DMARC and sender spoofing checks."""

import ipaddress
import re
from typing import List

from .models import Finding, ParsedEmail

MITRE_SPOOF = "T1566"          # Phishing
MITRE_IMPERSONATE = "T1656"    # Impersonation

FREE_MAIL = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com",
    "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.com",
}

BRAND_WORDS = [
    "bank", "esewa", "khalti", "paypal", "microsoft", "office365", "apple",
    "amazon", "netflix", "dhl", "fedex", "hmrc", "royal mail", "support",
    "security", "admin", "it helpdesk", "nepal telecom", "ncell",
]


_PRIVATE = [ipaddress.ip_network(n) for n in
            ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "0.0.0.0/8")]


def domain_of(addr: str) -> str:
    return addr.split("@")[-1].lower() if "@" in addr else ""


def auth_result(headers: List[str], mechanism: str) -> str:
    """Return pass/fail/softfail/none/... for spf, dkim or dmarc."""
    pattern = re.compile(rf"\b{mechanism}\s*=\s*([a-z]+)", re.I)
    for h in headers:
        m = pattern.search(h)
        if m:
            return m.group(1).lower()
    return "missing"


def extract_ips(received: List[str]) -> List[str]:
    ips = []
    for line in received:
        for cand in re.findall(r"\[?(\d{1,3}(?:\.\d{1,3}){3})\]?", line):
            try:
                ip = ipaddress.ip_address(cand)
            except ValueError:
                continue
            # Keep public IPs. Documentation ranges (TEST-NET) are kept too so
            # the synthetic training samples behave like real mail.
            internal = ip.is_loopback or ip.is_link_local or ip.is_multicast or any(
                ip in n for n in _PRIVATE)
            if not internal and cand not in ips:
                ips.append(cand)
    return ips


def analyse(pe: ParsedEmail) -> List[Finding]:
    f: List[Finding] = []
    all_auth = pe.auth_results + pe.received_spf

    spf = auth_result(all_auth, "spf")
    if spf == "missing" and pe.received_spf:
        m = re.match(r"\s*([a-z]+)", pe.received_spf[0], re.I)
        spf = m.group(1).lower() if m else "missing"
    dkim = auth_result(pe.auth_results, "dkim")
    dmarc = auth_result(pe.auth_results, "dmarc")

    for name, val in (("SPF", spf), ("DKIM", dkim), ("DMARC", dmarc)):
        if val in ("fail", "permerror"):
            sev = "high" if name == "DMARC" else "medium"
            f.append(Finding("HDR-001", f"{name} check failed", sev, "header",
                             f"{name}={val}", MITRE_SPOOF))
        elif val in ("softfail", "neutral", "temperror"):
            f.append(Finding("HDR-002", f"{name} weak result", "low", "header",
                             f"{name}={val}", MITRE_SPOOF))
        elif val in ("none", "missing"):
            f.append(Finding("HDR-003", f"{name} not present", "low", "header",
                             f"{name}={val}"))

    from_dom = domain_of(pe.from_addr)
    if pe.reply_to and domain_of(pe.reply_to) != from_dom:
        f.append(Finding("HDR-004", "Reply-To differs from From domain", "medium",
                         "header", f"From={pe.from_addr} Reply-To={pe.reply_to}",
                         MITRE_SPOOF))
    if pe.return_path and domain_of(pe.return_path) != from_dom:
        f.append(Finding("HDR-005", "Return-Path differs from From domain", "low",
                         "header", f"From={pe.from_addr} Return-Path={pe.return_path}"))

    disp = pe.from_display.lower()
    # Display name pretends to be an organisation but uses a free mailbox
    if from_dom in FREE_MAIL and any(w in disp for w in BRAND_WORDS):
        f.append(Finding("HDR-006", "Brand display name on free email provider",
                         "high", "header",
                         f"'{pe.from_display}' <{pe.from_addr}>", MITRE_IMPERSONATE))
    # Display name contains a different email address
    m = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", pe.from_display)
    if m and m.group(1).lower() != from_dom:
        f.append(Finding("HDR-007", "Display name contains a different address",
                         "high", "header", f"'{pe.from_display}' <{pe.from_addr}>",
                         MITRE_IMPERSONATE))
    return f
