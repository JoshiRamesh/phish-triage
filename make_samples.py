"""Generate the synthetic sample emails used for demos and tests.

All samples are FAKE and created for training. Domains, IPs (documentation
ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and people are fictional.
Run:  python samples/make_samples.py
"""

from email.message import EmailMessage
from pathlib import Path

HERE = Path(__file__).parent


def save(msg: EmailMessage, name: str):
    (HERE / name).write_bytes(bytes(msg))
    print("wrote", name)


def benign():
    m = EmailMessage()
    m["Return-Path"] = "<newsletter@trainingco.example>"
    m["Received"] = "from mail.trainingco.example (mail.trainingco.example [198.51.100.20]) by mx.company.example"
    m["Authentication-Results"] = ("mx.company.example; spf=pass smtp.mailfrom=trainingco.example; "
                                   "dkim=pass header.d=trainingco.example; dmarc=pass header.from=trainingco.example")
    m["From"] = "Training Team <newsletter@trainingco.example>"
    m["To"] = "ramesh@company.example"
    m["Subject"] = "Your December SOC workshop schedule"
    m["Date"] = "Tue, 01 Dec 2026 09:00:00 +0000"
    m["Message-ID"] = "<abc123@trainingco.example>"
    m.set_content("Hi Ramesh,\n\nHere is the schedule for the SOC workshop on 10 December.\n"
                  "Agenda: https://trainingco.example/workshops/soc-dec\n\nThanks,\nTraining Team")
    save(m, "benign_newsletter.eml")


def credential_harvest():
    m = EmailMessage()
    m["Return-Path"] = "<bounce@mailer-x.top>"
    m["Received"] = "from unknown (HELO mailer-x.top) ([203.0.113.66]) by mx.company.example"
    m["Received-SPF"] = "fail (domain of mailer-x.top does not designate 203.0.113.66 as permitted sender)"
    m["Authentication-Results"] = "mx.company.example; spf=fail smtp.mailfrom=mailer-x.top; dkim=none; dmarc=fail header.from=gmail.com"
    m["From"] = "eSewa Security Team <esewa.support.np@gmail.com>"
    m["Reply-To"] = "kyc-desk@mailer-x.top"
    m["To"] = "customer@company.example"
    m["Subject"] = "URGENT: Your wallet will be closed - KYC update required / तुरुन्त केवाईसी"
    m["Date"] = "Wed, 02 Dec 2026 06:12:00 +0545"
    m["Message-ID"] = "<x9z@mailer-x.top>"
    m.set_content("Dear Customer,\n\nYour account will be closed within 24 hours. "
                  "Update your KYC and confirm your password and MPIN immediately.\n"
                  "तपाईंको खाता बन्द हुनेछ। तुरुन्त केवाईसी अपडेट गर्नुहोस्।\n\n"
                  "http://203.0.113.66/esewa/login\n")
    m.add_alternative(
        "<p>Dear Customer,</p><p>Your account will be closed within 24 hours. "
        "Update your KYC and confirm your password and MPIN immediately.</p>"
        "<p><a href='http://esewa-kyc-verify.top/login?id=88'>https://www.esewa.com.np/kyc</a></p>"
        "<p>Or use: <a href='https://bit.ly/3fakeKYC'>secure link</a></p>"
        "<p>http://203.0.113.66/esewa/login</p>",
        subtype="html")
    save(m, "phish_credential_harvest.eml")


def malware_attachment():
    m = EmailMessage()
    m["Return-Path"] = "<accounts@supp1ier-invoices.xyz>"
    m["Received"] = "from smtp.supp1ier-invoices.xyz ([192.0.2.45]) by mx.company.example"
    m["Authentication-Results"] = "mx.company.example; spf=softfail smtp.mailfrom=supp1ier-invoices.xyz; dkim=fail; dmarc=none"
    m["From"] = "\"accounts@trusted-supplier.example\" <accounts@supp1ier-invoices.xyz>"
    m["To"] = "finance@company.example"
    m["Subject"] = "Invoice attached - payment failed, final notice"
    m["Date"] = "Thu, 03 Dec 2026 11:30:00 +0000"
    m["Message-ID"] = "<inv-7781@supp1ier-invoices.xyz>"
    m.set_content("Hello,\n\nPayment failed for invoice INV-7781. Please review the invoice attached "
                  "and process the wire transfer immediately to avoid late fees.\n\nRegards,\nAccounts")
    # Harmless placeholder bytes - NOT real malware.
    m.add_attachment(b"PLACEHOLDER - training sample, not malware", maintype="application",
                     subtype="octet-stream", filename="Invoice_INV-7781.pdf.exe")
    m.add_attachment(b"PLACEHOLDER macro doc", maintype="application",
                     subtype="vnd.ms-excel.sheet.macroEnabled.12", filename="Remittance.xlsm")
    save(m, "malware_attachment_invoice.eml")


def suspicious_delivery():
    m = EmailMessage()
    m["Return-Path"] = "<notify@parcel-alerts.example>"
    m["Received"] = "from mail.parcel-alerts.example ([198.51.100.77]) by mx.company.example"
    m["Authentication-Results"] = ("mx.company.example; spf=pass smtp.mailfrom=parcel-alerts.example; "
                                   "dkim=none; dmarc=none")
    m["From"] = "Parcel Alerts <notify@parcel-alerts.example>"
    m["To"] = "ramesh@company.example"
    m["Subject"] = "Delivery attempt failed - reschedule your parcel"
    m["Date"] = "Wed, 02 Dec 2026 14:05:00 +0000"
    m["Message-ID"] = "<p-551@parcel-alerts.example>"
    m.set_content("Dear Customer,\n\nWe could not deliver your parcel. Please reschedule "
                  "within 24 hours: https://tinyurl.com/resched-parcel\n")
    save(m, "suspicious_parcel_delivery.eml")


if __name__ == "__main__":
    suspicious_delivery()
    benign()
    credential_harvest()
    malware_attachment()
