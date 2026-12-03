# Phishing Triage Report — **SUSPICIOUS** (45/100)

| Field | Value |
|---|---|
| Subject | Delivery attempt failed - reschedule your parcel |
| From | Parcel Alerts &lt;notify@parcel-alerts.example&gt; |
| Reply-To | - |
| Return-Path | notify@parcel-alerts.example |
| Date | Wed, 02 Dec 2026 14:05:00 +0000 |

## Findings

| Severity | Rule | Finding | MITRE ATT&CK | Evidence |
|---|---|---|---|---|
| MEDIUM | URL-002 | URL shortener hides destination | T1566.002 | `hxxps://tinyurl[.]com/resched-parcel` |
| MEDIUM | CNT-URGENCY | Social engineering: urgency | T1598 | `matched: ['within 24 hours']` |
| LOW | HDR-003 | DKIM not present | - | `DKIM=none` |
| LOW | HDR-003 | DMARC not present | - | `DMARC=none` |
| LOW | CNT-GENERIC | Generic greeting (not personalised) | - | `generic salutation` |

## Indicators of Compromise (defanged)

- URL: `hxxps://tinyurl[.]com/resched-parcel`
- IP: `198.51.100.77`

## Recommended Actions

1. Escalate to SOC L2 / Incident Response with this report attached.
2. Search mail gateway for other recipients of the same sender/subject and purge.
3. Block sender address/domain at the email gateway.
4. Block listed URLs/domains on web proxy and DNS filter.
5. Check proxy logs: did any user click the link? If yes, reset their password and revoke sessions.
