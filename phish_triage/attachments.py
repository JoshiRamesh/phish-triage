"""Attachment risk analysis."""

from typing import List

from .models import Attachment, Finding

MITRE_ATTACH = "T1566.001"  # Phishing: Spearphishing Attachment

EXECUTABLE = {"exe", "scr", "com", "bat", "cmd", "pif", "msi", "js", "jse",
              "vbs", "vbe", "wsf", "hta", "ps1", "jar", "lnk", "cpl", "reg"}
MACRO_OFFICE = {"docm", "xlsm", "pptm", "dotm", "xlam", "xlsb"}
CONTAINERS = {"iso", "img", "vhd", "vhdx", "zip", "rar", "7z", "cab"}
HTML_FILES = {"html", "htm", "shtml", "svg"}
DOC_LIKE = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"}


def _exts(name: str) -> List[str]:
    parts = name.lower().split(".")
    return parts[1:] if len(parts) > 1 else []


def analyse(attachments: List[Attachment]) -> List[Finding]:
    f: List[Finding] = []
    for a in attachments:
        exts = _exts(a.filename)
        if not exts:
            continue
        last = exts[-1]
        ev = f"{a.filename} sha256={a.sha256[:16]}..."
        if last in EXECUTABLE:
            f.append(Finding("ATT-001", "Executable / script attachment", "critical",
                             "attachment", ev, MITRE_ATTACH))
        if len(exts) >= 2 and exts[-2] in DOC_LIKE and last not in DOC_LIKE:
            f.append(Finding("ATT-002", "Double extension disguise", "critical",
                             "attachment", ev, "T1036.007"))
        if last in MACRO_OFFICE:
            f.append(Finding("ATT-003", "Macro-enabled Office document", "high",
                             "attachment", ev, MITRE_ATTACH))
        if last in CONTAINERS:
            f.append(Finding("ATT-004", "Archive / disk image (can bypass filters)",
                             "medium", "attachment", ev, "T1553.005"))
        if last in HTML_FILES:
            f.append(Finding("ATT-005", "HTML/SVG attachment (HTML smuggling / fake login)",
                             "high", "attachment", ev, "T1027.006"))
    return f
