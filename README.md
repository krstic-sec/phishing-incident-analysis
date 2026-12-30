# 🛡️ Phishing & Social Engineering Incident Analysis

**Classification:** `TLP:CLEAR`  
**Framework Alignment:** NIST SP 800-61 Rev. 2/3 · MITRE ATT&CK® · RFC 5322  
**Analyst:** Luka Krstić (`krstic-sec`)

A structured Blue Team / SOC portfolio repository documenting real-world phishing and social engineering triage, email header forensics, detection evasion analysis, and OSINT threat intelligence lookups.

> ⚠️ **Safety & Privacy Notice:** All target PII and internal routing metadata have been sanitized (`krstic-sec@incidentreport.com`, `[Target User]`, `[REDACTED_INTERNAL_IPV6]`), and malicious infrastructure indicators have been defanged (`[.]`) to prevent accidental interaction. Documented strictly for defensive security research and educational purposes.

---

## 📂 Incident Case Index

| Case ID | Date | Category & Attack Vector | Key Indicators (Defanged) | Verdict | Report & Artifacts |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`IR-2026-1104`** | Nov 4, 2026 | **Social Engineering / Pretexting**<br>GitHub OSINT Scraping & Reply-Chain Lure (*"Hector Miller"*) | `hectormiller984321@gmail[.]com`<br>`211.22.182[.]103` (HiNet, TW) | 🔴 Malicious | [View Case #1](case-01-reply-chain-social-engineering/README.md) |
| **`IR-2026-1123`** | Nov 23, 2026 | **Credential & Payment Harvesting**<br>Cloud Storage Renewal Lure via GCS & Bayesian Poisoning | `alert-703-238334@fsoub[.]siy`<br>`sb048.globalleadmatrix[.]my[.]id`<br>`217.18.210[.]147` / `51.38.1[.]71`<br>`hxxp://storage[.]googleapis[.]com/ohedikechnew/...` | 🔴 Malicious | [View Case #2](case-02-cloud-storage-credential-harvest/README.md) |
| **`IR-2026-1230`** | Dec 30, 2026 | **Credential / Card Harvesting & Brand Impersonation**<br>OLX.ba / Viber Courier Lure (*X Express* typo-squat) | `x-expres[.]com`<br>`hxxps://x-expres[.]com/receive/2507955`<br>`+385 99 [REDACTED]`<br>`104.21.64[.]82` / `172.67.179[.]111` (Cloudflare) | 🔴 Malicious | [View Case #3](case-03-olx-viber-courier-phishing/README.md) |

---

## 🧭 Investigation Methodology

Every incident in this repository follows a standardized SOC triage workflow:
1. **Evidence Preservation & Sanitization:** Extracting raw RFC 5322 `.eml` source files and redacting victim identifiers.
2. **Header & Routing Forensics:** Inspecting `From` / `Return-Path` mismatches, `SPF`, `DKIM`, and `DMARC` alignment, and tracing `Received` hops from bottom to top.
3. **Behavioral & Evasion Analysis:** Identifying psychological triggers (urgency, pretexting) and anti-spam bypass techniques (linkless lures, full-block hyperlinks, Bayesian poisoning, legitimate cloud hosting abuse).
4. **OSINT Threat Intelligence:** Enriching originating IPs, domains, and URLs via **AbuseIPDB**, **VirusTotal**, and **MXToolbox**.
5. **ATT&CK Mapping & Remediation:** Mapping adversary TTPs to **MITRE ATT&CK®** and defining actionable perimeter blocks.
