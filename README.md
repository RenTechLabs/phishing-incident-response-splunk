# 🎣 Phishing Incident Investigation: MediSure Health Network

![SOC](https://img.shields.io/badge/Role-SOC%20Analyst-1f6feb) ![Splunk](https://img.shields.io/badge/SIEM-Splunk-black) ![NIST](https://img.shields.io/badge/Framework-NIST%20800--61-0a7d3b) ![MITRE](https://img.shields.io/badge/MITRE-T1566.002-red)

I investigated a phishing email pretending to be a **Microsoft security alert** at a healthcare organization. I confirmed it was fake, found which employees were affected using Splunk, and led the response.

> Simulated incident completed during the Amdari SOC internship. Names and logs are fictional.

## 📌 Summary

| | |
|---|---|
| **Threat** | Fake Microsoft "unusual sign-in" email built to steal passwords |
| **Verdict** | Confirmed phishing: failed SPF, DKIM and DMARC; sent from a blacklisted server |
| **Impact** | 2 staff clicked · 3 computers contacted the attacker · 1 failed login from Russia |
| **Data lost** | None |
| **Outcome** | Contained using the NIST incident response process |

📄 **[Read the full report](Incident_Report.md)**

## 🔍 How I investigated

1. **Reviewed the email:** fake sender name, Gmail reply address, and a "sign-in" dated after the email arrived.
2. **Checked the sender (MXToolbox):** failed every authentication check; sent from a blacklisted IP.
3. **Checked the link (VirusTotal):** flagged as phishing; part of a widely reused phishing kit.
4. **Searched the logs (Splunk):** found who clicked, which computers reached the attacker, and a failed login from Russia.
5. **Responded:** removed the email, blocked the attacker, reset passwords, added MFA.

<img src="screenshots/01_phishing_email_inbox_view.png" width="400"> <img src="screenshots/02_mxtoolbox_authentication_results.png" width="400">

<img src="screenshots/06_splunk_proxy_user_clicks.png" width="100%">

## 📂 Files

| File | What it is |
|---|---|
| [Incident_Report.md](Incident_Report.md) | Full investigation report |
| [splunk_queries.spl](splunk_queries.spl) | The Splunk searches I used |
| [iocs.csv](iocs.csv) | List of malicious domains, IPs and email addresses |
| [screenshots/](screenshots/) | Evidence from MXToolbox, VirusTotal and Splunk |

## 🧰 Skills

Email header analysis · SPF/DKIM/DMARC · Threat intelligence (VirusTotal) · Splunk (SPL) · Incident response (NIST) · MITRE ATT&CK · Report writing

## 👤 About me

**Shenee**, SOC analyst with a background in healthcare laboratory quality control. CompTIA Security+ · MBA.

🔗 *[Add your LinkedIn]*
