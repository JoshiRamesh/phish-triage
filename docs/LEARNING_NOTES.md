# Learning Notes — Phishing Analysis for SOC L1

Study notes written while building PhishTriage. Use them to revise for interviews and for CompTIA Security+.

## 1. Email authentication

| Check | Question it answers | Where to see it |
|---|---|---|
| **SPF** (Sender Policy Framework) | Is this mail server allowed to send for the *envelope* domain (Return-Path)? | `Received-SPF`, `Authentication-Results: spf=` |
| **DKIM** (DomainKeys Identified Mail) | Was the message signed by the domain and left unchanged? | `DKIM-Signature`, `dkim=` |
| **DMARC** | Do SPF/DKIM **align** with the visible `From:` domain, and what should happen if not? | `dmarc=` |

**Interview tip:** SPF can pass for an attacker's own domain. DMARC is what connects the check to the domain
the user actually *sees*. That's why `dmarc=fail` is weighted higher in PhishTriage.

## 2. Header red flags

- `Reply-To` going to a different domain → replies go to the attacker (common in **BEC** / invoice fraud)
- Display name "eSewa Security Team" but address `@gmail.com` → impersonation
- Display name containing a *different* email address → tricks mobile mail apps that hide the real address
- `Received` headers read **bottom to top**; the lowest one is closest to the real origin

## 3. URL red flags

- Raw IP address instead of a domain
- Shorteners (bit.ly, tinyurl) hide the destination; expand them safely in a sandbox
- **Typosquatting:** `paypai.com`, `khaIti.com` (capital I). Detected with **Levenshtein edit distance**
- **Punycode:** `xn--...` domains can look identical to real ones (IDN homograph)
- **Link text ≠ href:** text shows `www.esewa.com.np`, link goes to `esewa-kyc-verify.top`
- Brand name in a *subdomain*: `esewa.com.np.evil.top` → the real domain is `evil.top`
- Always **defang** IOCs in reports: `hxxp://evil[.]top`

## 4. Attachment red flags

- Executables and scripts: `.exe .scr .js .vbs .hta .lnk .ps1`
- **Double extension:** `Invoice.pdf.exe` (Windows hides known extensions)
- Macro documents: `.docm .xlsm`
- ISO/IMG/ZIP containers: used to bypass Mark-of-the-Web and email filters
- HTML attachments: fake login pages, **HTML smuggling**
- Never open the file. **Hash it (SHA256)** and look it up in VirusTotal

## 5. L1 phishing triage workflow (what I'd do on shift)

1. Get the original `.eml` from the user, not a forward or screenshot
2. Check headers (SPF/DKIM/DMARC, From vs Reply-To vs Return-Path)
3. Extract and defang URLs, IPs and hashes → reputation check (VirusTotal, AbuseIPDB, urlscan.io)
4. Decide: **benign / spam / phishing / malicious**
5. If malicious: search the mail gateway for other recipients → purge → block sender/URL/hash
6. Check proxy/EDR logs: did anyone click or run it? If yes → password reset, revoke sessions, isolate host
7. Document everything in the ticket and escalate to L2 if there was a compromise
8. Thank the reporter, because users who report are your best sensors

## 6. MITRE ATT&CK techniques to remember

T1566 Phishing · T1566.001 Attachment · T1566.002 Link · T1598 Phishing for Information ·
T1656 Impersonation · T1036.007 Double File Extension · T1027.006 HTML Smuggling
