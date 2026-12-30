# Case #3: OLX.ba / Viber Courier Impersonation & Card Harvesting (`IR-2026-1230`)

**Case ID:** `IR-2026-1230`  
**Date:** December 30, 2026  
**Classification:** `TLP:CLEAR`  
**Framework Alignment:** NIST SP 800-61 Rev. 2/3 · MITRE ATT&CK®  
**Analyst:** Luka Krstić (`krstic-sec`)  
**Verdict:** 🔴 **Malicious (Confirmed Phishing)**

## 1. Executive Summary
Following the publication of a legitimate classified listing on **OLX.ba** (4× 15" steel rims, 150 BAM), an adversary contacted the seller out-of-band via **Viber** from a Croatian mobile number (`+385 99 [REDACTED]`), posing as a local buyer ("Nikola" from Trebinje). The attacker attempted to lure the seller into submitting bank card details via a newly registered, typo-squatted courier phishing domain (`x-expres[.]com`) impersonating **X Express** (`x-express.ba`).

No financial or card data was disclosed. Basic CLI triage (`whois`, `dig`, `curl -I`) was conducted from an isolated Kali Linux VM, and abuse reports were dispatched to the registrar, Cloudflare, Google Safe Browsing, X Express, and OLX.ba.

## 2. Indicators of Compromise (IoCs)

| Indicator Type | Defanged Value | Notes / Context |
| :--- | :--- | :--- |
| **Domain** | `x-expres[.]com` | Typo-squat of legitimate courier `x-express.ba` (missing `s`, `.com` TLD) |
| **Phishing URL** | `hxxps://x-expres[.]com/receive/2507955` | Active dynamic card-harvesting lure (`HTTP/2 200`) |
| **Registrar** | `Dominet (HK) Limited` (Alibaba Cloud) | Abuse contact: `domainabuse@service[.]aliyun[.]com` |
| **Registration Date** | `2026-12-23T18:35:54Z` | Domain aged 7 days at time of attack (expires `2027-12-23`) |
| **Nameservers** | `ishaan.ns.cloudflare[.]com`<br>`jewel.ns.cloudflare[.]com` | Origin server hidden behind Cloudflare reverse proxy |
| **Proxy IPs** | `104.21.64[.]82`, `172.67.179[.]111` | Cloudflare Anycast edge IPs (not origin server) |
| **Contact Vector** | `+385 99 [REDACTED]` (Viber) | Foreign mobile prefix inconsistent with claimed domestic location |

## 3. Technical Triage & CLI Evidence

Non-interactive reconnaissance was performed via terminal to avoid executing client-side JavaScript or triggering unnecessary interaction:

```bash
# Domain registration & abuse contact lookup
whois x-expres.com | grep -iE "Registrar:|Creation Date:|Registry Expiry|Abuse|Name Server:"

# DNS resolution & HTTP header inspection
dig x-expres.com +short && curl -I -L --max-redirs 5 -A "Mozilla/5.0" "[https://x-expres.com/receive/2507955](https://x-expres.com/receive/2507955)"
```

### Key Findings
* **Newly Registered Domain (NRD):** Created on `2026-12-23` — 7 days prior to the lure.
* **Reverse Proxy Shielding:** Cloudflare masks the true hosting server IP (`server: cloudflare`, `cf-cache-status: DYNAMIC`, `no-store, no-cache`).
* **Out-of-Band Social Engineering:** Moving the conversation off OLX.ba to Viber bypasses in-platform scam detection and link warnings.
* **Scripted Pretext:** Claims payment can only be released after visiting an external courier link and contacting "support" (*"pišite podršci, oni će vam pomoći"*).

## 4. MITRE ATT&CK® Mapping

| Tactic | Technique ID | Technique Name | Application in Case |
| :--- | :--- | :--- | :--- |
| **Resource Development** | `T1583.001` | Acquire Infrastructure: Domains | Registered typo-squat `x-expres[.]com` 7 days before campaign |
| **Resource Development** | `T1584.001` | Compromise / Abuse Infrastructure | Placed phishing backend behind Cloudflare proxy |
| **Initial Access** | `T1566.002` | Phishing: Spearphishing Link | Distributed malicious payment-claim link via Viber |
| **Defense Evasion** | `T1036` | Masquerading | Impersonated legitimate courier brand (`x-express.ba`) |

## 5. Remediation & Reporting Actions

1. **Abuse & Takedown Reports:** Submitted to registrar (`domainabuse@service[.]aliyun[.]com`), **Cloudflare Abuse**, and **Google Safe Browsing**.
2. **Brand & Platform Notification:** Reported to **X Express** (`info@x-express.ba`) and **OLX.ba** support (`ID 303840`).
   * *Note on L1 Support Escalation:* Both domestic support desks responded with generic awareness templates rather than escalating the WHOIS/DNS indicators to their IT/security teams—highlighting the importance of direct registrar/CDN takedown reporting.
3. **Containment:** Blocked and reported the Viber contact; no credentials or card details were exposed.

## 6. Analyst Field Notes (Lessons Learned)
* **Out-of-Band Triage:** Attackers deliberately shift classified-marketplace victims to encrypted messengers (Viber/WhatsApp) to evade platform monitoring.
* **Cloudflare Attribution Limits:** Resolving a Cloudflare-proxied domain only yields edge IPs (`104.21.x.x` / `172.67.x.x`); origin unmasking requires law enforcement subpoena to the CDN/registrar.
* **Direct Takedowns Work Fastest:** For newly registered phishing domains, L1 brand support is often slow or template-driven; filing directly with the **registrar**, **CDN**, and **Safe Browsing** yields faster mitigation.
