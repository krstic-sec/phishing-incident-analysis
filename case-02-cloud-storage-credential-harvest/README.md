# 🛡️ Incident Response Report: Cloud Storage Renewal Credential Harvesting & Filter Evasion Analysis

**Classification:** `TLP:CLEAR`  
**Framework Alignment:** NIST SP 800-61 Rev. 2/3 · MITRE ATT&CK® · RFC 5322  

> ⚠️ **Safety & Privacy Notice:** All personal identifiers and internal routing metadata of the target recipient have been sanitized (`krstic-sec@incidentreport.com`, `target-user`), and attacker infrastructure indicators have been defanged (`[.]`) to prevent accidental interaction. This case study is documented strictly for defensive security research and educational purposes.

---

## 📋 1. Executive Summary

* **Incident ID:** `IR-2026-1123`
* **Analyst:** Luka Krstić (`krstic-sec`)
* **Date of Email:** November 23, 2026
* **Date of Analysis:** December 4, 2026
* **Attack Vector:** Email — Brand Impersonation / Credential & Payment Harvesting (Cloud Storage Abuse & Bayesian Poisoning)
* **Verdict:** 🔴 **MALICIOUS** (Confirmed Phishing & Financial/Credential Harvesting Campaign)

**Summary:**  
An unsolicited HTML email bearing the high-urgency subject line *"⛔ ACCOUNT SUSPENDED — YOUR ACCOUNT AND ALL DATA WILL BE DELETED."* and masquerading as a *"Cloud Services"* billing failure notice was intercepted for forensic analysis. Technical header inspection revealed severe domain spoofing (`fsoub[.]siy` vs. `sb048.globalleadmatrix[.]my[.]id`), complete SPF/DKIM alignment failure, absent DMARC policies, and multi-hop routing through blacklisted infrastructure (`216.244.76[.]116`, `51.38.1[.]71`, and `217.18.210[.]147`). To evade spam gateways, the threat actor wrapped the entire message layout inside a single hyperlink pointing to a phishing payload hosted on legitimate Google Cloud Storage (`storage[.]googleapis[.]com`), padded with large blocks of hidden multi-language text and obfuscated HTML tags (Bayesian poisoning / hash-busting).

---

## 📂 2. Evidence & Artifacts

* 📄 **[Sanitized Raw Email Sample (`.eml.txt`)](phishing,sanitized_sample_4.12.emlt)** — Complete raw RFC 5322 headers, MIME digest boundaries, and obfuscated HTML payload with target PII redacted.

| Header / Body Artifact | Observed Value | Security Assessment |
| :--- | :--- | :--- |
| **From** | `target-user <alert-703-238334@fsoub[.]siy>` | Spoofed display name + non-existent `.siy` domain with zero DNS/DMARC records |
| **Return-Path / Sender** | `703-238334@sb048.globalleadmatrix[.]my[.]id` | Mismatched sending infrastructure domain (`.my.id` subdomain) |
| **Subject** | `⛔ ACCOUNT SUSPENDED — YOUR ACCOUNT AND ALL DATA WILL BE DELETED.` | Extreme psychological urgency hook mismatched with body content (*Cloud Storage renewal*) |
| **Message-ID** | `<24069-target-user@B9P0RFU[.]siy>` | Forged non-resolvable `.siy` domain |
| **X-Originating-IP** | `217.18.210[.]147` | Flagged malicious host on AbuseIPDB for high-volume phishing & brute-force campaigns |
| **Relay Hop 1 & 2 IPs** | `216.244.76[.]116` / `51.38.1[.]71` | Blacklisted relays utilizing forged `HELO` banners (`efianalytics[.]com`, `docs.google[.]com`) |
| **Payload URL** | `hxxp://storage[.]googleapis[.]com/ohedikechnew/ohedikechnew1[.]html` | Malicious phishing page hosted on abused Google Cloud Storage bucket (flagged by VirusTotal) |

---

## 🔍 3. Technical Header & Authentication Forensics

Using raw `.eml` inspection and **MXToolbox Email Header Analyzer**, the following authentication failures and forged routing hops were identified:

### Email Authentication (`SPF`, `DKIM`, `DMARC`)
* **SPF (Sender Policy Framework):** `Authenticated: PASS` (for `sb048.globalleadmatrix[.]my[.]id` via IP `51.38.1[.]71`), **Alignment: `FAIL`** — The authorized sending domain does not match the `From` header domain (`fsoub[.]siy`).
* **DKIM (DomainKeys Identified Mail):** `Authenticated: PASS` (`d=703.238334.uVyR.sb048.globalleadmatrix[.]my[.]id`), **Alignment: `FAIL`** — Cryptographically signed by the attacker's sending subdomain rather than the visible `From` domain.
* **DMARC:** `FAIL` (`No DMARC Record Found` for `_dmarc.fsoub[.]siy`) — Because both SPF and DKIM alignment failed and the spoofed `.siy` domain lacks a valid DNS/DMARC policy, DMARC compliance completely failed.

### Routing Path (`Received` Chain)
Tracing the message hops from origin to destination:
1. **Originating Client (`X-Originating-IP`):** `217.18.210[.]147` injected the message with forged metadata (`X-Google-Sender-Delegation: Trusted Sender` spoofing).
2. **Hop 1 (Relay):** `efianalytics[.]com` (`216.244.76[.]116`) forwarded the message over `ESMTPS` at `18:35:14 UTC` (listed on DNS blacklists).
3. **Hop 2 (Relay — 23s delay):** Server `success.pnc[.]com` (`51.38.1[.]71`) connected to `mx.google.com` using a forged `HELO` identity (`docs.google[.]com`) at `18:35:37 UTC` (also listed on DNS blacklists).
4. **Hop 3 (Delivery):** Received by Google internal SMTP relays (`2002:a05:7300:109:b0:383:2f20:4d50`) and quarantined/flagged.

---

## 🧠 4. Behavioral & Detection Evasion Analysis

The threat actor layered multiple anti-analysis and spam-filter evasion techniques inside the HTML body:

1. **Subject-to-Body Mismatch & Artificial Urgency:**  
   The subject line threatens immediate account termination and permanent data deletion, while the email body claims a routine *Cloud Storage* subscription renewal failure (`Subscription ID: CLDSTRG-92837465`) requiring payment card updates.
2. **Full-Block Hyperlink Wrapping:**  
   The entire 600px HTML table layout is enclosed inside a single outer `<a href="...">` tag. Clicking anywhere on the white card, text, warning banner, or *"Update payment method"* button redirects the victim to the credential/payment harvesting page.
3. **Legitimate Cloud Infrastructure Abuse (`storage.googleapis.com`):**  
   Rather than hosting the phishing form on a newly registered domain that gateways immediately block, the attacker uploaded `ohedikechnew1.html` to a public **Google Cloud Storage** bucket (`storage[.]googleapis[.]com`) to inherit Google's high domain reputation.
4. **Bayesian Poisoning & Hash-Busting:**  
   Below the visible HTML closing tag, the message embeds hidden `<object style="display:none;">` blocks, zero-opacity `<div>` elements, HTML comments containing a fabricated French cover letter (*"Alberto Butts"*), random strings (`--SD1V4W6W`, `3FTHA7FA3G83`), excerpts from French university student union announcements, and hundreds of randomized pseudo-HTML tags (`<julfxloq05>`, `<iew74v2zge>`). This technique randomizes the message hash per recipient and dilutes statistical spam classifiers with benign vocabulary.

---

## 🌐 5. OSINT & Threat Intelligence Lookups

### 1. Originating IP Reputation (`AbuseIPDB` — `217.18.210[.]147`)
* **Historical Reports:** 7 reports from 6 distinct reporters (active since April 2025 through November 2026).
* **Threat Categories:** `Phishing`, `Email Spam`, `Web Spam`, `Brute-Force`, `Bad Web Bot`, `Web App Attack`, `DDoS Attack`.
* **Campaign Correlation:** Analyst comments explicitly link `217.18.210[.]147` to high-volume phishing bombardments using deceptive storage/account themes (*"Storage 100% Full"*, *"Failure Notice"*) and randomized `.my.id` / `.uqd` sender domains (`@thWc.sb003.primesummerboutique[.]my[.]id`, `@iBYmtZg[.]uqd`).

### 2. Payload URL Analysis (`VirusTotal`)
* **Target URL:** `hxxp://storage[.]googleapis[.]com/ohedikechnew/ohedikechnew1[.]html`
* **Resolved Infrastructure:** `storage.googleapis.com` (`74.125.132[.]207`, HTTP `200 OK`, `text/html`).
* **Detection Verdict:** Flagged as **Phishing** by **Phishing Database** and **SafeToOpen** (`2/93` security vendors), confirming active credential/payment theft hosting on Google Cloud Storage.

---

## 🎯 6. MITRE ATT&CK® Mapping

| Tactic | Technique ID | Technique Name | Observed Implementation |
| :--- | :--- | :--- | :--- |
| **Resource Development** | `T1583.001` | Acquire Infrastructure: Domains | Rotating disposable `.my.id` subdomains (`sb048.globalleadmatrix[.]my[.]id`) |
| **Resource Development** | `T1608.001` | Stage Capabilities: Upload Malware/Phishing | Hosting `ohedikechnew1.html` on public Google Cloud Storage (`storage[.]googleapis[.]com`) |
| **Initial Access** | `T1566.002` | Phishing: Spearphishing Link | Full-card hyperlink redirecting to Cloud Storage credential/payment lure |
| **Defense Evasion** | `T1036.005` | Masquerading: Match Legitimate Name or Location | Forging `HELO docs.google[.]com` and generic *"Cloud Services"* billing branding |
| **Defense Evasion** | `T1027` | Obfuscated Files or Information | Bayesian poisoning via hidden `<object>` blocks, French text, and randomized HTML tags |

---

## 🚨 7. Indicators of Compromise (IoCs)

    # Malicious IP Addresses
    217.18.210[.]147
    51.38.1[.]71
    216.244.76[.]116

    # Malicious & Spoofed Domains / Sender Addresses
    alert-703-238334@fsoub[.]siy
    fsoub[.]siy
    B9P0RFU[.]siy
    703-238334@sb048.globalleadmatrix[.]my[.]id
    sb048.globalleadmatrix[.]my[.]id
    globalleadmatrix[.]my[.]id
    success.pnc[.]com

    # Phishing Payload URLs (Defanged)
    hxxps://storage[.]googleapis[.]com/ohedikechnew/ohedikechnew1[.]html

---

## 🛡️ 8. Remediation & Defensive Recommendations

1. **Email Gateway & Authentication Enforcement:**
   * Block inbound traffic from `217.18.210[.]147`, `51.38.1[.]71`, `216.244.76[.]116`, and wildcard domains `*.globalleadmatrix[.]my[.]id` and `*.siy`.
   * Configure Secure Email Gateways (SEGs) to reject messages with **SPF/DKIM alignment failures** and non-existent `From` TLD/DNS records (`NXDOMAIN`).
   * Add content-filtering rules to flag emails containing hidden `<object style="display:none;">` blocks or excessive malformed/non-standard HTML tags.
2. **Cloud Provider Abuse Reporting & Web Proxy Controls:**
   * Report the malicious bucket object `storage.googleapis.com/ohedikechnew/ohedikechnew1.html` to **Google Cloud Trust & Safety / Abuse** for immediate takedown.
   * Block the specific URI path `/ohedikechnew/` on web proxies and DNS filters (without blocking legitimate `storage.googleapis.com` enterprise traffic).
3. **Log Hunting & User Verification:**
   * Query proxy and firewall logs for any internal HTTP/HTTPS requests to `/ohedikechnew/ohedikechnew1.html`; if any user interacted with the page, immediately invalidate active sessions and initiate payment card/credential rotation.

---

## 💡 9. Analyst Field Notes (Key Takeaways)

* **SPF/DKIM Pass ≠ Domain Alignment:** Learned the critical distinction between authentication (`PASS`) and alignment (`FAIL`). An attacker can configure valid SPF and DKIM records on their own disposable domain (`globalleadmatrix.my.id`) while forging a completely different `From` address (`fsoub.siy`), which is why **DMARC alignment** is essential to detect spoofing.
* **Abuse of Trusted Cloud Platforms:** Observed how attackers host phishing pages on legitimate cloud storage (`storage.googleapis.com`) to bypass domain-age checks and URL reputation filters.
* **Bayesian Poisoning & HTML Obfuscation:** Identified real-world anti-spam evasion inside raw `.eml` source code—attackers inject hidden multi-language text, fake resumes, and randomized HTML tags to break hash-based signatures and confuse statistical spam filters.
* **Multi-Source OSINT Correlation:** Combined **MXToolbox** (header routing & blacklist checks), **AbuseIPDB** (historical campaign correlation for `217.18.210.147`), and **VirusTotal** (URI-level phishing detection) to confirm a malicious verdict even when hosted on Google infrastructure.
