# From the CCTV Control Room to the SOC: Why I Built PhishTriage

## Where I started

Before I came to the UK, I spent almost four years as a **Junior Network Administrator** in Nepal, managing firewall
rules, user access and patching for Windows and Linux systems. I knew how networks worked, but I wanted to
understand how they are **attacked and defended**. So I moved to London and completed an **MSc in Computer Science
(Cyber Security)** at Staffordshire University.

## What my UK job taught me

While studying and job-hunting in London, I have worked as an **SIA-licensed Door Supervisor and CCTV Operator**.
It isn't an IT job, but it trained me in the same habits a SOC analyst needs every shift:

| In the CCTV control room | In a Security Operations Center |
|---|---|
| Watch many live camera feeds | Watch many alerts in the SIEM |
| Spot behaviour that "doesn't look right" | Spot anomalies and indicators of compromise |
| Decide fast: ignore, monitor or escalate | Triage: false positive, investigate or escalate |
| Check ID before letting someone in | Verify the sender (SPF / DKIM / DMARC) before trusting an email |
| Write a clear, time-stamped incident report | Write an incident ticket with evidence and IOCs |
| Follow escalation procedures under pressure | Follow the incident response playbook |
| Work nights and weekends | Work 24/7 SOC shifts |

I realised I was already doing **detect → triage → escalate → report**, just with cameras instead of logs.

## Why phishing?

Phishing is still one of the most common ways attackers get in, and checking emails that users report is one of the
first jobs given to a **SOC Level 1 analyst**. During my **Security Blue Team** certifications (BTJA, Certified
Phishing Prevention Specialist) and the **TryHackMe SOC Level 1** path, I analysed phishing emails by hand: reading
headers, checking links, hashing attachments. It's slow and repetitive, and that is exactly the kind of work
analysts automate.

I also noticed something personal: friends and family in Nepal regularly receive fake messages about **digital-wallet
KYC updates, lottery prizes and bank account closures**, often written in Nepali. Most free tools only understand
English. So I added **Nepali-language detection** and checks for impersonation of popular Nepali services.

## What I built

**PhishTriage** turns my manual checklist into a repeatable tool:

1. Verifies **SPF, DKIM and DMARC**, the email equivalent of checking someone's ID at the door
2. Spots **spoofed senders** and Reply-To tricks
3. Analyses every link for **IP addresses, shorteners, typosquats and fake brand domains**
4. Flags **dangerous attachments** like `invoice.pdf.exe`
5. Detects **pressure and credential-stealing language** in English and Nepali
6. Maps everything to **MITRE ATT&CK**, scores the risk and recommends the **next IR actions**
7. Writes the **incident report** for me, because a good report matters as much as a good detection

## What I learned building it

- How email authentication really works, and why **DMARC** is the check that ties SPF and DKIM to the visible sender
- Writing **detection logic** that balances catching attacks against creating **false positives** (my first version
  flagged the real eSewa link in the email text as an IOC; I fixed it)
- Writing **unit tests** so a detection rule doesn't silently break
- Handling API keys safely with **environment variables**
- Thinking like an attacker *and* a defender: every rule started with "how would I trick someone?"

## What's next

I'm studying for **CompTIA Security+** and building a **Wazuh home SOC lab**. Next, PhishTriage will send its results
into the SIEM as events. My goal is a **SOC Analyst** role in Nepal, helping banks, fintechs and public institutions
defend against the scams I see every day.

— *Ramesh Joshi, London*
