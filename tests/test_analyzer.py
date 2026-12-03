from pathlib import Path

import pytest

from phish_triage.analyzer import analyse_email, analyse_path, verdict_for
from phish_triage.attachments import analyse as att_analyse
from phish_triage.headers import auth_result, extract_ips
from phish_triage.models import Attachment, ParsedEmail
from phish_triage.urls import analyse as url_analyse, defang, levenshtein, registered_domain

SAMPLES = Path(__file__).parent.parent / "samples"


def ids(findings):
    return {f.rule_id for f in findings}


# ---------- end-to-end on sample emails ----------
@pytest.mark.parametrize("name,verdict", [
    ("benign_newsletter.eml", "LIKELY SAFE"),
    ("suspicious_parcel_delivery.eml", "SUSPICIOUS"),
    ("phish_credential_harvest.eml", "MALICIOUS"),
    ("malware_attachment_invoice.eml", "MALICIOUS"),
])
def test_sample_verdicts(name, verdict):
    assert analyse_path(SAMPLES / name, enrich_ti=False).verdict == verdict


def test_credential_harvest_key_findings():
    r = analyse_path(SAMPLES / "phish_credential_harvest.eml", enrich_ti=False)
    assert {"URL-001", "URL-008", "URL-011", "HDR-004", "HDR-006"} <= ids(r.findings)
    assert "203.0.113.66" in r.ips
    assert "T1566.002" in r.to_dict()["mitre_techniques"]


def test_malware_attachment_key_findings():
    r = analyse_path(SAMPLES / "malware_attachment_invoice.eml", enrich_ti=False)
    assert {"ATT-001", "ATT-002", "ATT-003", "HDR-007"} <= ids(r.findings)


# ---------- unit tests ----------
def test_auth_result_parsing():
    h = ["mx; spf=fail smtp.mailfrom=x; dkim=pass; dmarc=none"]
    assert auth_result(h, "spf") == "fail"
    assert auth_result(h, "dkim") == "pass"
    assert auth_result(h, "dmarc") == "none"
    assert auth_result([], "spf") == "missing"


def test_private_ips_ignored():
    assert extract_ips(["from a [10.1.2.3] by b", "from c [8.8.8.8]"]) == ["8.8.8.8"]


def test_typosquat_and_legit_domain():
    _, f = url_analyse("visit https://paypai.com/login", "")
    assert "URL-009" in ids(f)
    _, f = url_analyse("visit https://www.paypal.com/myaccount", "")
    assert not ids(f) & {"URL-008", "URL-009"}


def test_nepal_domain_suffix():
    assert registered_domain("www.esewa.com.np") == "esewa.com.np"
    assert registered_domain("login.esewa.com.np.evil.top") == "evil.top"


def test_punycode_detected():
    _, f = url_analyse("https://xn--pypal-4ve.com/", "")
    assert "URL-003" in ids(f)


def test_link_text_mismatch():
    _, f = url_analyse("", "<a href='https://evil.example/x'>www.mybank.com</a>")
    assert "URL-011" in ids(f)


def test_double_extension():
    a = Attachment("cv.pdf.scr", "application/octet-stream", 10, "0" * 64)
    assert {"ATT-001", "ATT-002"} <= ids(att_analyse([a]))


def test_nepali_keywords():
    pe = ParsedEmail(subject="चिट्ठा", text_body="तपाईंले पुरस्कार जित्नुभयो। ओटीपी पठाउनुहोस्")
    r = analyse_email(pe, enrich_ti=False)
    assert {"CNT-FINANCIAL_LURE", "CNT-CREDENTIALS"} <= ids(r.findings)


def test_helpers():
    assert levenshtein("esewa", "esewa") == 0
    assert levenshtein("khalti", "khaIti") == 1
    assert defang("http://a.b/c") == "hxxp://a[.]b/c"
    assert verdict_for(0) == "LIKELY SAFE"
    assert verdict_for(45) == "SUSPICIOUS"
    assert verdict_for(90) == "MALICIOUS"
