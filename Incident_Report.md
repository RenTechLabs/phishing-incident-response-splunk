# MediSure Health Network – Phishing Incident Investigation Report

**Incident ID:** MediSure-PHISH-2023-08-15 · **Analyst:** Shenee · **Classification:** Credential phishing (Microsoft impersonation) · **Framework:** NIST SP 800-61

---

## Table of Contents
1. [Executive Summary](#10-executive-summary)
2. [Introduction](#20-introduction)
3. [Objectives](#30-objectives)
4. [Methodology](#40-methodology)
5. [Investigation Findings](#50-investigation-findings)
6. [Incident Response and Mitigation](#60-incident-response-and-mitigation)
7. [Risk and Impact Assessment](#70-risk-and-impact-assessment)
8. [Ongoing Monitoring](#80-ongoing-monitoring)
9. [Awareness and Training](#90-awareness-and-training)
10. [Conclusion](#100-conclusion)
- [Appendix A: Indicators of Compromise](#appendix-a-indicators-of-compromise)
- Appendix B: Splunk Queries → [splunk_queries.spl](splunk_queries.spl)
- [Appendix C: Original Phishing Email](#appendix-c-original-phishing-email)

---

## 1.0 Executive Summary

A fake Microsoft security alert reached MediSure Health Network staff on 15 August 2023. Two employees clicked its link, and the attacker then tried to sign in to one of their accounts from Russia. The sign-in failed, and no patient data or systems were affected.

MediSure depends on electronic health records, patient portals and email to deliver care. That makes staff credentials a direct route to protected health information (PHI). A single stolen login could lead to HIPAA violations, financial penalties, disruption to clinical services and lost patient trust.

The Security Operations Center (SOC) confirmed the email was credential phishing:

- **Fake sender:** the email failed every authentication check (SPF, DKIM and DMARC) and came from a blacklisted IP address.
- **Fake link:** the "secure your account" link pointed to a non-Microsoft domain that security vendors flag as phishing.
- **Fake alert:** the "suspicious sign-in" it reported was dated after the email arrived.
- **User impact:** Splunk logs showed two users visited the phishing sites, a third device contacted the attacker's server, and Bob's account was targeted with a sign-in attempt from Russia.

The threat was contained by removing the email, blocking the attacker's infrastructure, securing the affected accounts and checking every device involved. **Overall risk is rated High at detection and Low after containment.** This report recommends required MFA, stricter handling of email that fails authentication, targeted Splunk monitoring and regular phishing awareness training.

## 2.0 Introduction

The SOC investigated a suspicious email sent to `employee@medisurehealthnetwork.com` that claimed to be a Microsoft account alert.

**Background.** MediSure is a healthcare provider that relies heavily on digital systems. Phishing is the most common way attackers get into healthcare networks, because staff work under time pressure and PHI is worth more to criminals than credit card data. This investigation followed MediSure's Phishing Investigation and Response Playbook and the NIST incident response lifecycle.

**Incident overview.** The email used the display name "Microsoft account team" but came from an unrelated domain, access-accsecurity.com. Replies went to an outside Gmail address. The message warned of a sign-in from Russia and urged the reader to "secure your account" through a link to `https://sign.in/`. A hidden tracking pixel reported back to the attacker when the email was opened.

| Item | Detail |
| --- | --- |
| Date received | 15 August 2023, 23:15 UTC (7:15 PM EDT) |
| Attack type | Credential phishing, impersonating Microsoft |
| Users who clicked | 2 (Alice and Bob) |
| Devices that contacted the attacker | 3 (10.1.5.23, 10.1.5.45, 10.1.5.89) |
| Account targeted | `bob@medisurehealthnetwork.com` (failed sign-in from Russia) |
| Data exfiltration | None detected |
| Risk rating | High at detection; Low after containment |
| Status | Contained; 30-day monitoring in progress |

## 3.0 Objectives

The investigation set out to confirm whether the email was phishing and to protect MediSure's staff, systems and patient data. The objectives were to:

1. Examine the email for impersonation, pressure tactics and suspicious links.
2. Verify the sender with SPF, DKIM and DMARC checks, and trace the route the message took.
3. Identify the attacker's infrastructure: domains, IP addresses, URLs and tracking components.
4. Find out from Splunk logs whether any staff opened, clicked or entered credentials.
5. Contain the threat and limit exposure of PHI and user credentials.
6. Strengthen long-term defenses through monitoring, detection rules and staff awareness.

## 4.0 Methodology

The investigation ran in seven phases, moving from the email itself to the network and then to response.

| Phase | Activity | Purpose |
| --- | --- | --- |
| 1. Initial email review | Examined the sender, subject, body and links as the recipient saw them | Identify visible warning signs and social engineering tactics |
| 2. Domain and authentication checks | Analyzed the full header in MXToolbox | Confirm whether the sender was genuine; trace and blacklist-check the relay servers |
| 3. Link and domain analysis | Submitted URLs, domains and IPs to VirusTotal | Check whether the infrastructure is known to be malicious, without visiting it |
| 4. Network traffic analysis | Searched proxy, firewall and authentication logs in Splunk | Find who clicked, which devices contacted the attacker, and any credential misuse |
| 5. Incident response | Contained, eradicated and recovered, following NIST SP 800-61 | Stop further exposure and secure affected accounts |
| 6. Continuous monitoring | Built SIEM alerts for related activity | Catch follow-up or similar attacks early |
| 7. Reporting | Documented findings, actions and recommendations | Inform leadership and support staff training |

All analysis used reputation and analysis tools only. The phishing link was never opened from a production device, and no malware was run, in line with the project scope.

### 4.1 Tools Used

| Tool | Role in the investigation |
| --- | --- |
| MXToolbox | Header analysis, SPF/DKIM/DMARC checks, relay tracing and blacklist lookups |
| VirusTotal | Reputation checks of URLs, domains and IPs across security vendors |
| Splunk (Free) | Searching proxy, firewall and authentication logs for user interaction with the phishing infrastructure |

---

# 5.0 Investigation Findings

## 5.1 Initial Email Review

The email showed several phishing signs that an ordinary employee could spot without any technical tools. It was reviewed as it appeared in the recipient's mail client. The full header and body are in Appendix C.

| Field | Detail |
| --- | --- |
| Subject | Microsoft account unusual sign in activity |
| Displayed sender | Microsoft account team |
| Actual sender | `no-reply@access-accsecurity.com` |
| Reply-To | Solution Team <`solutionteamrecognizd03@gmail.com`> |
| Recipient | `employee@medisurehealthnetwork.com` |
| Received | 15 August 2023, 23:15 UTC (7:15 PM EDT) |

![Phishing email in the recipient's inbox](screenshots/01_phishing_email_inbox_view.png)

*Figure 1: The phishing email as it appeared in the recipient's inbox.*

**Key indicators**

- **Fake sender name:** "Microsoft account team" hid an address on an unrelated domain.
- **Different reply address:** replies went to a free Gmail account with a misspelled name ("recognizd").
- **Impossible timeline:** the reported sign-in (16 Aug 2023, 00:05 GMT) came about 50 minutes after the email arrived. The alert described an event that hadn't happened yet.
- **Generic content:** no recipient name, no Microsoft logo and no footer, and the wording "the Microsoft account" instead of "your account".
- **Misleading link:** "secure your account" pointed to `https://sign.in/`, not a Microsoft domain.
- **Hidden tracking pixel:** an invisible image from thebandalisty.com told the attacker when the email was opened.
- **Pressure tactics:** fear (a sign-in from Russia), urgency ("immediately") and a trusted brand.
- **After-hours delivery:** sent at 7:15 PM Eastern, when staff read email quickly and the SOC has fewer people on shift.

**Assessment:** suspected credential phishing impersonating Microsoft. Escalated for authentication checks, link analysis and log correlation.

## 5.2 Domain and Authentication Checks

The email failed all five authentication checks and came from a blacklisted IP, which confirms the sender was not Microsoft. The full header was analyzed with the MXToolbox Header Analyzer to test SPF, DKIM and DMARC, trace the relay servers and check them against blacklists.

| Check | Result |
| --- | --- |
| DMARC compliant | Fail: no DMARC record found |
| SPF authenticated | Fail: 89.144.44.41 is not an authorized sender for access-accsecurity.com |
| SPF alignment | Fail |
| DKIM authenticated | Fail: no DKIM signature |
| DKIM alignment | Fail |

![MXToolbox delivery information](screenshots/02_mxtoolbox_authentication_results.png)

*Figure 2: MXToolbox delivery information showing all five authentication checks failed.*

**Relay path**

| Hop | From | To | Time (UTC) | Delay | Blacklist |
| --- | --- | --- | --- | --- | --- |
| 1 | atujpdfghher.co.uk (89.144.44.41) | mail.access-accsecurity.com | 15 Aug 22:11:12 | — | Listed |
| 2 | mail.access-accsecurity.com (89.144.44.41) | Microsoft EOP, North America | 23:12:22 | 1 hour | Listed |
| 3 | Microsoft EOP, North America (40.92.22.48) | Microsoft EOP, Europe | 23:14:38 | 2 minutes | Clean |
| 4 | Microsoft EOP, Europe (52.101.12.5) | mail.pot (MediSure) | 23:15:12 | 34 seconds | Clean |

![MXToolbox relay information](screenshots/03_mxtoolbox_relay_path_blacklist.png)

*Figure 3: MXToolbox relay information showing the blacklisted sending IP and the one-hour delay.*

**Findings**

- **Blacklisted origin:** The IP address 89.144.44.41 appears on public blacklists.
    ◦ What it means: the server is already known for sending spam or malicious email.
- **The email was sent from a temporary computer.:** It had a random, made-up name (atujpdfghher.co.uk) and sent the email through the attacker's own mail server.
   ◦ What it means: attackers use temporary computers like this so the email can't easily be traced back to them.
- **Suspicious delay:** the message sat for 1 hour on the attacker's server before being relayed.
   ◦ What it means: a delay like this points to a faked timestamp or a deliberately timed send.
- **It passed through Microsoft's servers:** The attacker routed it through Microsoft's email system.
    ◦ What it means: this made it look trustworthy, but Microsoft never approved it.
- **Its ID number looks faked:** Every email has a unique ID, and this one repeats part of itself.
    ◦ What it means: a real Microsoft email would have a correctly formed ID.
  
**Assessment:** the sender is not genuine. This is a confirmed spoofed phishing email sent from known malicious infrastructure.

## 5.3 Link and Domain Analysis

VirusTotal confirmed the email's link leads to a flagged, non-Microsoft domain, and that the email was built from a widely reused phishing template. Indicators were checked by reputation lookup only; the link was never visited.

**Phishing link: `https://sign.in/`**

| Item | Result |
| --- | --- |
| Detections | 2 of 93 vendors (Gridinsoft: Phishing; Webroot: Malicious); alphaMountain.ai rates it Suspicious |
| Resolved IP | 199.191.50.11 |
| Behavior | Redirects to `https://resultsearchnow.com/` with tracking parameters |
| Status | Parked domain (scanned 13 Nov 2026) |

![VirusTotal results for sign.in](screenshots/04_virustotal_sign_in_url.png)

*Figure 4: VirusTotal results for the phishing link sign.in.*

The domain is now parked and redirects through a tracking service, which is typical of a phishing site that has been taken down or re-used. A recipient who clicked in August 2023 would most likely have reached a fake Microsoft sign-in page. The low detection count today reflects the domain's current state, not its risk at the time of the attack.

**Sign-in IP in the email body: 103.225.77.255**

| Item | Result |
| --- | --- |
| Detections | 0 of 92 vendors; community score -4 (users voted it malicious) |
| Related files | 103 files refer to this IP, including several phishing email samples (.eml); 3 malicious files contain it |

![VirusTotal relations for 103.225.77.255](screenshots/05_virustotal_decoy_ip_relations.png)

*Figure 5: VirusTotal relations for 103.225.77.255, showing phishing email samples that contain the same IP.*

This IP is a decoy. It appears in many known copies of this phishing email, which shows the message comes from a phishing template in wide circulation rather than a real Microsoft alert. No vendor flags the IP directly because the attacker never operated it.

**Assessment:** the link is malicious and not owned by Microsoft, and the "sign-in" details are fabricated from a reused phishing kit.

## 5.4 Network Traffic Analysis (Splunk)

Splunk showed that two employees clicked the phishing link, three devices contacted the attacker's infrastructure, and an attacker then tried to sign in to Bob's account from Russia. The proxy, firewall and authentication logs (medicure_phishing_combined_logs.csv) were searched for the indicators found in earlier phases:

- **Domains:** sign.in, access-accsecurity.com
- **IPs:** 89.144.44.41 (sending server), 103.225.77.255 (decoy IP in the email body)


### 5.4.1 Proxy Logs: Who Visited the Phishing Sites

```spl
source="medicure_phishing_combined_logs.csv" log_type=proxy
(url_domain="sign.in" OR url_domain="access-accsecurity.com")
| stats count by user, src_ip, url_domain
```

| User | Workstation | Domains visited |
| --- | --- | --- |
| `alice@medisurehealthnetwork.com` | 10.1.5.23 | access-accsecurity.com, sign.in |
| `bob@medisurehealthnetwork.com` | 10.1.5.45 | access-accsecurity.com, sign.in |

![Splunk proxy log results](screenshots/06_splunk_proxy_user_clicks.png)

*Figure 6: Proxy logs showing Alice and Bob visiting both phishing domains.*

**Finding:** two employees opened the phishing link. Each visited both the link destination and the attacker's sending domain.

### 5.4.2 Firewall Logs: Connections to the Attacker's Server

```spl
source="medicure_phishing_combined_logs.csv" log_type=firewall
(dest_ip="89.144.44.41" OR dest_ip="103.225.77.255")
| stats count by src_ip, dest_ip
```

| Internal host | Destination | Connections |
| --- | --- | --- |
| 10.1.5.23 (Alice) | 89.144.44.41 | 1 |
| 10.1.5.89 (unidentified) | 89.144.44.41 | 2 |

![Splunk firewall log results](screenshots/07_splunk_firewall_attacker_connections.png)

*Figure 7: Firewall logs showing internal hosts connecting to 89.144.44.41.*

**Findings:**

- Two internal machines connected directly to the server that sent the phishing email.
- **10.1.5.89 isn't linked to any user in the proxy logs.** It's a third affected device that had to be identified and investigated.
- No traffic went to the decoy IP 103.225.77.255, which is expected since the attacker never used it.

### 5.4.3 Authentication Logs: Attempted Account Takeover

```spl
source="medicure_phishing_combined_logs.csv" log_type=auth location="Russia"
| stats count by user, result, location
```

| User | Result | Location |
| --- | --- | --- |
| `bob@medisurehealthnetwork.com` | Failure | Russia |

![Splunk authentication log results](screenshots/08_splunk_auth_russia_login.png)

*Figure 8: Authentication logs showing a failed sign-in from Russia on Bob's account.*

**Finding:** someone in Russia tried to sign in to Bob's account after he visited the phishing site. The attempt failed, but it strongly suggests his credentials were captured. Bob's account was treated as compromised.

### 5.4.4 Summary by User

```spl
source="medicure_phishing_combined_logs.csv"
(url_domain="sign.in" OR url_domain="access-accsecurity.com" OR dest_ip="89.144.44.41"
 OR dest_ip="103.225.77.255" OR location="Russia")
| stats count by user
```

| User | Events | What happened |
| --- | --- | --- |
| `alice@medisurehealthnetwork.com` | 2 | Visited both phishing domains; no suspicious sign-ins |
| `bob@medisurehealthnetwork.com` | 3 | Visited both phishing domains, then a failed sign-in from Russia |

![Splunk events by user](screenshots/09_splunk_events_by_user.png)

*Figure 9: Phishing-related events by user.*

This summary counts only events that carry a user name. Firewall events don't, so host 10.1.5.89 and Alice's firewall connection are missing from it. Any review of affected users must include the firewall results.

### 5.4.5 Impact

| Area | Assessment |
| --- | --- |
| User interaction | Confirmed: two employees clicked the link |
| Credential compromise | Likely for Bob; no misuse seen for Alice |
| Network exposure | Three hosts (10.1.5.23, 10.1.5.45, 10.1.5.89) contacted the phishing infrastructure |
| Data exfiltration | None found in the available logs |

## 6.0 Incident Response and Mitigation

The response followed the NIST incident response lifecycle (SP 800-61). Once phishing and user interaction were confirmed, the SOC moved straight from analysis into containment.

### 6.1 Containment

The priority was to stop the attacker reaching more users and to cut off access to exposed accounts.

- **Removing the email:** the message was found and deleted from every MediSure mailbox by subject, sender and Message-ID.
- **Cutting off the attacker:** traffic to 89.144.44.41, access-accsecurity.com, sign.in and thebandalisty.com was denied at the firewall, web proxy and DNS level. The decoy IP 103.225.77.255 went on a watchlist instead, since it was never part of the attack path.
- **Protecting accounts:** Bob's account was suspended because his credentials had already been tried from Russia. Alice and Bob had their passwords changed and all active sessions ended.
- **Isolating devices:** hosts 10.1.5.23, 10.1.5.45 and 10.1.5.89 were taken off the network until they could be examined.

### 6.2 Eradication

All three computers were scanned for viruses and came back clean. That fits an attack meant to steal passwords, not to install harmful software. The unidentified computer (10.1.5.89) was matched to its owner using the network's records of which device had that address. A final search of the logs confirmed no other staff or computers had contacted the attacker.

### 6.3 Recovery

1. **Accounts:** Alice and Bob regained access only after resetting passwords and enrolling in multi-factor authentication (MFA).
2. **Devices:** all three hosts were reconnected after being confirmed clean.
3. **Monitoring:** a 30-day period of closer monitoring began, with Splunk alerts on these users and devices for unusual sign-in locations or contact with known indicators.
4. **Staff:** the three affected users got a short one-to-one briefing on the warning signs in this email.

### 6.4 Lessons Learned

| Gap found | Playbook change |
| --- | --- |
| The email reached inboxes despite failing every authentication check | Recommend quarantining or flagging mail that fails DMARC |
| The reply address was different from the sender's address | Recommend adding "check whether the Reply-To address matches the sender" to the email review checklist |
| The user summary missed host 10.1.5.89 | Link device IPs to user identities in Splunk |
| An attacker tried to sign in after a user clicked | Any confirmed click on a credential-phishing link now triggers session termination and a password reset |
| Two employees clicked the link | Add fake Microsoft security alerts to phishing simulations |

Metrics to record for future comparison: time to detect, time to contain, number of users who clicked, and number of staff who reported the email.

## 7.0 Risk and Impact Assessment

The incident is contained, with low residual risk. The ratings below follow the confidentiality, integrity and availability (CIA) model.

| Area | Rating | Basis |
| --- | --- | --- |
| Confidentiality | Moderate | Bob's credentials were probably captured; the sign-in failed and no PHI access was detected |
| Integrity | Low | No records, emails or system settings were changed |
| Availability | None | Clinical and business services ran without interruption |
| Regulatory (HIPAA) | Low–Moderate | No PHI exposure found; a documented HIPAA breach risk assessment should confirm no notification is required |
| Residual | Low | Depends on the 30-day monitoring period closing with no further activity |

### 7.1 Recommendations

| Timeframe | Action |
| --- | --- |
| Now (0–48 hours) | Keep all indicator blocks in place. Finish MFA enrollment for affected users. Close out the 10.1.5.89 investigation. Preserve the email, logs and screenshots as evidence. |
| Next 30 days | Require MFA for all staff, starting with clinical, finance and IT roles. Add an "External sender" banner. Detect look-alike domains and impersonated brand names. Recommend the email gateway sandbox links and quarantine DMARC failures. |
| Ongoing | Run quarterly phishing simulations and track click and report rates. Add healthcare threat intelligence feeds to Splunk. Review the phishing playbook every year. |

## 8.0 Ongoing Monitoring

These Splunk detections were built or recommended so a similar attack is caught earlier.

| Alert | Purpose |
| --- | --- |
| Traffic to any indicator from this incident | Catch repeat visits or a new campaign on the same infrastructure |
| Sign-ins from unexpected countries or impossible travel, especially after a flagged click | Detect use of stolen credentials |
| Inbound mail failing SPF, DKIM and DMARC | Flag spoofed senders before users act |
| A brand name such as "Microsoft" sent from a domain the brand doesn't own | Detect brand-impersonation phishing |
| New inbox rules, forwarding or app permissions on a mailbox | Detect account takeover |
| A spike in blocked web requests | Show when a phishing wave is active |

## 9.0 Awareness and Training

Technical controls stopped this attack after the fact; staff awareness stops the next one before anyone clicks. Training built on this email focuses on four habits:

1. **Look past the name:** "Microsoft account team" means nothing until you check the actual address.
2. **Hover first:** link text can say anything; the real destination is what matters.
3. **Question the details:** this alert described a sign-in that happened after the email arrived.
4. **Report it:** send suspicious messages to the security team instead of clicking, replying or deleting them.

## 10.0 Conclusion

What looked like a routine Microsoft security notice was a credential-theft attempt. It came from a blacklisted server, failed every email authentication check and was built from a phishing template already circulating online. The evidence showed it was fake from several angles: the sender wasn't Microsoft, the link pointed to a flagged domain, and the sign-in it warned about hadn't happened yet.

The attack still worked on two employees. Splunk showed Alice and Bob visiting the phishing sites and a third device reaching the attacker's server, followed by a failed attempt from Russia to sign in to Bob's account. No patient data or systems were affected.

Following the NIST lifecycle, MediSure removed the email, blocked the attacker's infrastructure, secured the affected accounts and confirmed every involved device was clean. Required MFA, stricter email filtering, targeted Splunk monitoring and regular training will put MediSure in a stronger position against future phishing. The most important control remains an employee who stops to check before clicking.

## Appendix A: Indicators of Compromise

The same list is available as [iocs.csv](iocs.csv).

| Type | Indicator | Role |
| --- | --- | --- |
| IP | 89.144.44.41 | Sending server (blacklisted) |
| IP | 199.191.50.11 | Resolved IP of sign.in |
| IP | 103.225.77.255 | Decoy sign-in IP in email body |
| Domain | access-accsecurity.com | Sender domain |
| Domain | atujpdfghher.co.uk | Originating host |
| Domain | sign.in | Phishing link destination |
| Domain | resultsearchnow.com | Redirect target of sign.in |
| Domain | thebandalisty.com | Tracking pixel host |
| Email | `no-reply@access-accsecurity.com` | Sender address |
| Email | `solutionteamrecognizd03@gmail.com` | Reply-To address |
| Subject | Microsoft account unusual sign in activity | Email subject |
| Message-ID | 06550bd4-ce4e-4e8c-acf9-f8936085be09 | Unique message identifier |

## Appendix C: Original Phishing Email

The full header and body of the email analyzed in Section 5. Do not visit the links.

```
Return-Path: <no-reply@access-accsecurity.com>
Received: from DB8EUR06HT123.eop-EUR06.prod.protection.outlook.com (unknown [52.101.12.5])
	by mail.pot (Postfix) with ESMTP id 9F2C519A8C
	for <employee@medisurehealthnetwork.com>; Wed, 16 Aug 2023 00:15:12 +0100 (BST)
Received: from MW2NAM04FT048.eop-NAM04.prod.protection.outlook.com (unknown [40.92.22.48])
	by DB8EUR06HT123.eop-EUR06.prod.protection.outlook.com with ESMTP id 7DF3A27D00
	for <employee@medisurehealthnetwork.com>; Wed, 16 Aug 2023 01:14:38 +0200 (CEST)
Received: from mail.access-accsecurity.com (mail.access-accsecurity.com [89.144.44.41])
	by MW2NAM04FT048.eop-NAM04.prod.protection.outlook.com with ESMTP id 5B3FC1E2
	for <employee@medisurehealthnetwork.com>; Wed, 16 Aug 2023 00:12:22 +0100 (BST)
Received: from atujpdfghher.co.uk (unknown [89.144.44.41])
	by mail.access-accsecurity.com (Postfix) with ESMTPA id 1C2D23E4
	for <employee@medisurehealthnetwork.com>; Wed, 16 Aug 2023 00:11:12 +0200 (CEST)
Authentication-Results: mail.pot;
	spf=fail (mail.pot: domain of access-accsecurity.com does not designate 89.144.44.41 as permitted sender) smtp.mailfrom=no-reply@access-accsecurity.com;
	dkim=none (no signature);
	dmarc=permerror (no valid record) header.from=access-accsecurity.com
Received-SPF: Fail (mail.pot: domain of access-accsecurity.com does not designate 89.144.44.41 as permitted sender) client-ip=89.144.44.41; envelope-from=no-reply@access-accsecurity.com; helo=mail.access-accsecurity.com;
X-MS-Exchange-Organization-AuthAs: Anonymous
X-MS-Exchange-Organization-AuthSource: MW2NAM04FT048.eop-NAM04.prod.protection.outlook.com
Message-ID: <06550bd4-ce4e-4e8c-acf9-f8936085be09@MW2NAM04FT048.eop-MW2NAM04FT048.eop-NAM04.prod.protection.outlook.com>
From: "Microsoft account team" <no-reply@access-accsecurity.com>
Reply-To: Solution Team <solutionteamrecognizd03@gmail.com>
To: employee@medisurehealthnetwork.com
Subject: Microsoft account unusual sign in activity
Date: Wed, 16 Aug 2023 00:15:00 +0100
MIME-Version: 1.0
Content-Type: text/html; charset=UTF-8
Content-Transfer-Encoding: 7bit

<html>
  <body>
    <p><strong>We detected something unusual about a recent sign-in to the Microsoft account</strong></p>
    <p>Sign-in details:</p>
    <ul>
      <li><strong>Country/region:</strong> Russia</li>
      <li><strong>IP address:</strong> 103.225.77.255</li>
      <li><strong>Date:</strong> Wed, 16 Aug 2023 00:05:41 GMT</li>
      <li><strong>Platform:</strong> Windows</li>
      <li><strong>Browser:</strong> Chrome</li>
    </ul>
    <p>If this was you, you can safely ignore this email. If not, we recommend that you <a href="https://sign.in/">secure your account</a> immediately.</p>
    <!-- Tracking pixel: http://thebandalisty.com/track/o41799GCMXp22448528DkRM49413Hwr34421lnRD176 -->
  </body>
</html>
```
