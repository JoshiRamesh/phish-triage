# 🎣 PhishTriage — SOC Level 1 Phishing Email Analyzer

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![Tests](https://img.shields.io/badge/tests-15%20passing-brightgreen)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-red)
![License](https://img.shields.io/badge/license-MIT-lightgrey)
![No dependencies](https://img.shields.io/badge/dependencies-none-success)

**PhishTriage** is a Python tool for **SOC analysts** that triages suspicious emails (`.eml`) in seconds.
It checks **SPF, DKIM and DMARC**, detects **sender spoofing**, **malicious URLs**, **typosquatting and brand
impersonation**, **dangerous attachments**, and **social-engineering language in English and Nepali**. It maps
every finding to **MITRE ATT&CK**, extracts **IOCs**, gives a **risk score and verdict**, and writes an
**incident-response-ready report**.

> Built by **Ramesh Joshi**, MSc Cyber Security, while moving from physical security operations in London
> into a **SOC / Blue Team** career. [Read the story behind this project →](docs/STORY.md)

---

## ✨ Features

| Area | What it detects |
|---|---|
| **Email authentication** | SPF / DKIM / DMARC fail, softfail or missing |
| **Sender spoofing** | Reply-To and Return-Path mismatch, brand name on Gmail/Yahoo, fake address in the display name |
| **URL analysis** | Raw-IP links, URL shorteners, punycode/IDN homographs, high-risk TLDs, `@` tricks, excessive subdomains, **typosquatting (Levenshtein distance)**, **brand impersonation** (eSewa, Khalti, PayPal, Microsoft, HMRC…), link text ≠ real destination |
| **Attachments** | Executables, **double extensions** (`invoice.pdf.exe`), macro-enabled Office files, ISO/ZIP containers, HTML smuggling, SHA256 hashes |
| **Social engineering (NLP keywords)** | Urgency, credential requests (password, OTP, MPIN, KYC), financial lures, authority impersonation, in **English + Nepali (देवनागरी)** |
| **Threat intelligence (optional)** | VirusTotal URL and file-hash reputation, AbuseIPDB sender-IP reputation |
| **Output** | Console, **JSON (SIEM/SOAR-ready)**, **Markdown incident report**; defanged IOCs; exit codes for automation |
| **Playbook** | Recommended containment actions (block, purge, reset credentials, EDR hash block) |

## 🚀 Quick start

```bash
git clone https://github.com/<your-username>/phish-triage.git
cd phish-triage
python -m phish_triage samples/phish_credential_harvest.eml --no-enrich
```

No external packages are needed (pure Python standard library).

```bash
# Markdown reports for every sample
python -m phish_triage samples/*.eml -f md -o reports/ --no-enrich

# JSON output to send into Splunk / Elastic / a SOAR playbook
python -m phish_triage suspicious.eml -f json

# With threat-intel enrichment (keys are read from environment variables, never from code)
export VT_API_KEY=xxxx
export ABUSEIPDB_API_KEY=xxxx
python -m phish_triage suspicious.eml
```

**Exit codes:** `0` = likely safe, `1` = suspicious, `2` = malicious, so it can be used inside scripts and pipelines.

## 🖥️ Example output

```
================================================================
 PhishTriage verdict: MALICIOUS   (risk score 100/100)
================================================================
 Subject : URGENT: Your wallet will be closed - KYC update required / तुरुन्त केवाईसी
 From    : eSewa Security Team <esewa.support.np@gmail.com>
 ReplyTo : kyc-desk@mailer-x.top

 Findings:
   [!!] URL-008   Possible 'esewa' impersonation [T1566.002]
   [! ] HDR-001   DMARC check failed [T1566]
   [! ] HDR-006   Brand display name on free email provider [T1656]
   [! ] URL-001   URL uses raw IP address [T1566.002]
   [! ] URL-011   Link text does not match destination [T1566.002]
   [! ] CNT-CREDENTIALS  Social engineering: credentials [T1598]
   ...
 Recommended actions:
   1. Escalate to SOC L2 / Incident Response with this report attached.
   2. Search mail gateway for other recipients of the same sender/subject and purge.
   ...
```

Full example reports are in [`example_reports/`](example_reports/).

## 🧪 Sample emails

All samples are **synthetic training emails** (fictional domains, documentation IP ranges, harmless placeholder
attachments). Regenerate them with `python samples/make_samples.py`.

| Sample | Scenario | Verdict |
|---|---|---|
| `benign_newsletter.eml` | Legitimate newsletter, SPF/DKIM/DMARC pass | ✅ LIKELY SAFE |
| `suspicious_parcel_delivery.eml` | Fake parcel notice with URL shortener | ⚠️ SUSPICIOUS |
| `phish_credential_harvest.eml` | Nepali digital-wallet KYC scam (credential harvesting) | ❌ MALICIOUS |
| `malware_attachment_invoice.eml` | Fake invoice with `.pdf.exe` + macro file (BEC / malware) | ❌ MALICIOUS |

## 🗺️ MITRE ATT&CK coverage

| Technique | Name | Rules |
|---|---|---|
| T1566 | Phishing | HDR-001/002/004 |
| T1566.001 | Spearphishing Attachment | ATT-001, ATT-003 |
| T1566.002 | Spearphishing Link | URL-001 to URL-011 |
| T1598 | Phishing for Information | CNT-* |
| T1656 | Impersonation | HDR-006, HDR-007 |
| T1036.007 | Masquerading: Double File Extension | ATT-002 |
| T1027.006 | HTML Smuggling | ATT-005 |
| T1553.005 | Mark-of-the-Web Bypass (ISO/IMG) | ATT-004 |

## 🏗️ Architecture

```
.eml ──► parser.py ──► headers.py      (SPF/DKIM/DMARC, spoofing, sender IPs)
                  ├──► urls.py         (extraction, typosquat, impersonation)
                  ├──► attachments.py  (extensions, hashes)
                  ├──► content.py      (EN + NE social-engineering keywords)
                  └──► enrich.py       (VirusTotal, AbuseIPDB – optional)
                              │
                     analyzer.py  ──► score ──► verdict ──► playbook actions
                              │
                     report.py   ──► text | JSON | Markdown
```

## 🧠 What I learned

See [`docs/LEARNING_NOTES.md`](docs/LEARNING_NOTES.md): how SPF, DKIM and DMARC really work, why attackers use
Reply-To tricks, how typosquat detection works, and how an L1 analyst should triage a reported phish.

## 🛣️ Roadmap

- [ ] Wazuh / Splunk integration (send JSON results as events)
- [ ] Machine-learning classifier trained on public phishing datasets
- [ ] Screenshot of landing page via sandbox (urlscan.io API)
- [ ] QR-code phishing (quishing) detection in image attachments
- [ ] Web dashboard for the SOC team

## ⚠️ Disclaimer

For **defensive security, education and SOC training** only. Do not upload real customer emails to public
repositories. Threat-intel API keys must be kept in environment variables.

---

**Keywords:** SOC Analyst · Blue Team · Phishing Analysis · Email Security · Threat Detection · Incident Response ·
DFIR · MITRE ATT&CK · IOC Extraction · Threat Intelligence · SPF DKIM DMARC · Python Security Automation ·
Cyber Security Nepal · Security Operations Center

**Author:** Ramesh Joshi · [ramesh-joshi.com.np](https://ramesh-joshi.com.np) ·
[LinkedIn](https://www.linkedin.com/in/ramesh-joshi-7472aa256)
