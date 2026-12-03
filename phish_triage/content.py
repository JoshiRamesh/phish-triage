"""Social-engineering language detection (English + Nepali)."""

import re
from typing import Dict, List

from .models import Finding

MITRE_SE = "T1598"  # Phishing for Information

# category -> (severity, keyword list). Nepali in Devanagari and romanised.
KEYWORDS: Dict[str, tuple] = {
    "urgency": ("medium", [
        "urgent", "immediately", "within 24 hours", "act now", "final notice",
        "last warning", "expires today", "suspended", "will be closed",
        "तुरुन्त", "तत्काल", "अन्तिम सूचना", "बन्द हुनेछ", "turuntai",
    ]),
    "credentials": ("high", [
        "verify your account", "confirm your password", "enter your pin",
        "update your kyc", "kyc update", "login to restore", "otp", "mpin",
        "पासवर्ड", "पिन नम्बर", "केवाईसी", "ओटीपी",
    ]),
    "financial_lure": ("medium", [
        "you have won", "lottery", "prize", "refund", "cashback", "gift card",
        "wire transfer", "bank details", "invoice attached", "payment failed",
        "चिट्ठा", "पुरस्कार", "जित्नुभयो", "रकम फिर्ता", "upahar",
    ]),
    "authority": ("low", [
        "hmrc", "police", "court", "tax", "nepal rastra bank", "ceo", "director",
        "it department", "security team", "राष्ट्र बैंक", "प्रहरी",
    ]),
}


def _strip_html(html: str) -> str:
    return re.sub(r"<[^>]+>", " ", html or "")


def analyse(subject: str, text: str, html: str) -> List[Finding]:
    body = f"{subject}\n{text}\n{_strip_html(html)}".lower()
    f: List[Finding] = []
    for cat, (sev, words) in KEYWORDS.items():
        hits = [w for w in words if w.lower() in body]
        if hits:
            f.append(Finding(f"CNT-{cat.upper()}", f"Social engineering: {cat.replace('_', ' ')}",
                             sev, "content", f"matched: {hits[:5]}", MITRE_SE))
    if re.search(r"dear (customer|user|client|valued|sir/madam)", body):
        f.append(Finding("CNT-GENERIC", "Generic greeting (not personalised)", "low",
                         "content", "generic salutation"))
    return f
