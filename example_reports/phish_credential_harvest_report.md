# Phishing Triage Report — **MALICIOUS** (100/100)

| Field | Value |
|---|---|
| Subject | URGENT: Your wallet will be closed - KYC update required / तुरुन्त केवाईसी |
| From | eSewa Security Team &lt;esewa.support.np@gmail.com&gt; |
| Reply-To | kyc-desk@mailer-x.top |
| Return-Path | bounce@mailer-x.top |
| Date | Wed, 02 Dec 2026 06:12:00 +0545 |

## Findings

| Severity | Rule | Finding | MITRE ATT&CK | Evidence |
|---|---|---|---|---|
| CRITICAL | URL-008 | Possible 'esewa' impersonation | T1566.002 | `hxxp://esewa-kyc-verify[.]top/login?id=88 (real: esewa.com.np)` |
| HIGH | HDR-001 | DMARC check failed | T1566 | `DMARC=fail` |
| HIGH | HDR-006 | Brand display name on free email provider | T1656 | `'eSewa Security Team' <esewa.support.np@gmail.com>` |
| HIGH | URL-001 | URL uses raw IP address | T1566.002 | `hxxp://203[.]0[.]113[.]66/esewa/login` |
| HIGH | URL-011 | Link text does not match destination | T1566.002 | `shows 'https://www.esewa.com.np/kyc' -> hxxp://esewa-kyc-verify[.]top/login?id=88` |
| HIGH | CNT-CREDENTIALS | Social engineering: credentials | T1598 | `matched: ['confirm your password', 'update your kyc', 'kyc update', 'mpin', 'केवाईसी']` |
| MEDIUM | HDR-001 | SPF check failed | T1566 | `SPF=fail` |
| MEDIUM | HDR-004 | Reply-To differs from From domain | T1566 | `From=esewa.support.np@gmail.com Reply-To=kyc-desk@mailer-x.top` |
| MEDIUM | URL-004 | High-risk top-level domain | T1566.002 | `hxxp://esewa-kyc-verify[.]top/login?id=88` |
| MEDIUM | URL-002 | URL shortener hides destination | T1566.002 | `hxxps://bit[.]ly/3fakeKYC` |
| MEDIUM | CNT-URGENCY | Social engineering: urgency | T1598 | `matched: ['urgent', 'immediately', 'within 24 hours', 'will be closed', 'तुरुन्त']` |
| LOW | HDR-003 | DKIM not present | - | `DKIM=none` |
| LOW | HDR-005 | Return-Path differs from From domain | - | `From=esewa.support.np@gmail.com Return-Path=bounce@mailer-x.top` |
| LOW | URL-006 | Unencrypted HTTP link | - | `hxxp://esewa-kyc-verify[.]top/login?id=88` |
| LOW | URL-010 | Credential-lure words in URL | - | `hxxp://esewa-kyc-verify[.]top/login?id=88 words=['login', 'verify', 'kyc']` |
| LOW | URL-010 | Credential-lure words in URL | - | `hxxps://bit[.]ly/3fakeKYC words=['kyc']` |
| LOW | URL-006 | Unencrypted HTTP link | - | `hxxp://203[.]0[.]113[.]66/esewa/login` |
| LOW | URL-010 | Credential-lure words in URL | - | `hxxp://203[.]0[.]113[.]66/esewa/login words=['login']` |
| LOW | CNT-GENERIC | Generic greeting (not personalised) | - | `generic salutation` |

## Indicators of Compromise (defanged)

- URL: `hxxp://esewa-kyc-verify[.]top/login?id=88`
- URL: `hxxps://bit[.]ly/3fakeKYC`
- URL: `hxxp://203[.]0[.]113[.]66/esewa/login`
- IP: `203.0.113.66`

## Recommended Actions

1. Escalate to SOC L2 / Incident Response with this report attached.
2. Search mail gateway for other recipients of the same sender/subject and purge.
3. Block sender address/domain at the email gateway.
4. Block listed URLs/domains on web proxy and DNS filter.
5. Check proxy logs: did any user click the link? If yes, reset their password and revoke sessions.
6. Raise incident ticket and notify affected users with an awareness message.
