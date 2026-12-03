"""URL extraction and heuristic analysis."""

import ipaddress
import re
from html.parser import HTMLParser
from typing import List, Tuple
from urllib.parse import urlparse

from .models import Finding

MITRE_LINK = "T1566.002"  # Phishing: Spearphishing Link

URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc",
}
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf",
    "work", "support", "rest", "cam", "icu", "monster", "live",
}
LURE_WORDS = ["login", "verify", "update", "secure", "account", "kyc",
              "password", "wallet", "unlock", "confirm", "signin", "reset"]

# Legitimate domains of brands commonly impersonated (UK + Nepal).
BRAND_DOMAINS = {
    "esewa": "esewa.com.np",
    "khalti": "khalti.com",
    "paypal": "paypal.com",
    "microsoft": "microsoft.com",
    "office": "office.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "hmrc": "gov.uk",
    "royalmail": "royalmail.com",
    "dhl": "dhl.com",
    "ntc": "ntc.net.np",
    "ncell": "ncell.axiata.com",
    "nrb": "nrb.org.np",
}


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: List[Tuple[str, str]] = []  # (href, visible text)
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def registered_domain(host: str) -> str:
    """Rough eTLD+1 (handles .com.np / .co.uk style suffixes)."""
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in {"com", "co", "org", "gov", "net", "edu", "ac"} \
            and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def extract(text: str, html: str) -> Tuple[List[str], List[Tuple[str, str]]]:
    urls: List[str] = []
    anchors: List[Tuple[str, str]] = []
    if html:
        lp = _LinkParser()
        lp.feed(html)
        anchors = [(h, t) for h, t in lp.links if h and h.lower().startswith("http")]
    # Ignore URLs that only appear as visible link text (that's the bait, not
    # the destination) - URL-011 compares text vs href separately.
    html_no_anchor_text = re.sub(r"<a\b[^>]*>.*?</a>", " ", html or "", flags=re.I | re.S)
    for u in [h for h, _ in anchors] + URL_RE.findall(text or "") + URL_RE.findall(html_no_anchor_text):
        u = u.rstrip(".,;")
        if u not in urls:
            urls.append(u)
    return urls, anchors


def defang(url: str) -> str:
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def analyse(text: str, html: str) -> Tuple[List[str], List[Finding]]:
    urls, anchors = extract(text, html)
    f: List[Finding] = []

    for url in urls:
        p = urlparse(url)
        host = (p.hostname or "").lower()
        d = defang(url)
        reg = registered_domain(host)
        sld = reg.split(".")[0]

        try:
            ipaddress.ip_address(host)
            f.append(Finding("URL-001", "URL uses raw IP address", "high", "url", d, MITRE_LINK))
        except ValueError:
            pass
        if host in SHORTENERS:
            f.append(Finding("URL-002", "URL shortener hides destination", "medium", "url", d, MITRE_LINK))
        if "xn--" in host:
            f.append(Finding("URL-003", "Punycode / IDN homograph domain", "high", "url", d, MITRE_LINK))
        if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            f.append(Finding("URL-004", "High-risk top-level domain", "medium", "url", d, MITRE_LINK))
        if "@" in p.netloc:
            f.append(Finding("URL-005", "'@' in URL hides real host", "high", "url", d, MITRE_LINK))
        if p.scheme == "http":
            f.append(Finding("URL-006", "Unencrypted HTTP link", "low", "url", d))
        if host.count(".") >= 4:
            f.append(Finding("URL-007", "Excessive subdomains", "medium", "url", d, MITRE_LINK))

        # Brand impersonation: brand name in host but not the real domain,
        # or a typosquat (1-2 edits away from the brand).
        for brand, real in BRAND_DOMAINS.items():
            if reg == real or host.endswith("." + real):
                continue
            if brand in host.replace("-", "").replace(".", ""):
                f.append(Finding("URL-008", f"Possible '{brand}' impersonation",
                                 "critical", "url", f"{d} (real: {real})", MITRE_LINK))
                break
            if len(brand) >= 5 and 0 < levenshtein(sld, brand) <= 2:
                f.append(Finding("URL-009", f"Typosquat of '{brand}'", "critical",
                                 "url", f"{d} (real: {real})", MITRE_LINK))
                break

        if reg in BRAND_DOMAINS.values():
            continue  # genuine brand domain - don't flag lure words
        path = (p.path + "?" + p.query).lower()
        hits = [w for w in LURE_WORDS if w in path or w in host]
        if hits:
            f.append(Finding("URL-010", "Credential-lure words in URL", "low", "url",
                             f"{d} words={hits}"))

    # Visible link text shows one domain but href goes to another
    for href, txt in anchors:
        m = re.search(r"([a-z0-9-]+\.)+[a-z]{2,}", txt.lower())
        if not m:
            continue
        shown = registered_domain(m.group(0))
        real = registered_domain(urlparse(href).hostname or "")
        if shown and real and shown != real:
            f.append(Finding("URL-011", "Link text does not match destination",
                             "high", "url", f"shows '{txt}' -> {defang(href)}", MITRE_LINK))
    return urls, f
