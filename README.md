# 🔍 attacktheworld – Multi‑Tool OSINT & Reconnaissance Script

This Bash script automates a wide range of open‑source intelligence (OSINT), network discovery, and vulnerability research tasks. It accepts user input (names, emails, domains, IPs, phone numbers, etc.) and runs parallelized scans using dozens of popular tools.

## 📦 Included Tools by Category

### 🕵️ OSINT & Social Media Discovery

| Tool | Purpose |
|------|---------|
| [Sherlock](https://github.com/sherlock-project/sherlock) | Find usernames across ~300 social networks and websites. |
| [Maigret](https://github.com/soxoj/maigret) | Advanced username search that collects profile photos, bios, and other rich metadata. |
| [Holehe](https://github.com/megadose/holehe) | Check if an email address is registered on various online services without alerting the target. |
| [Sylva](https://github.com/notsoshant/sylva) | Username enumeration using “branch” queries (alternative to Sherlock). |
| [NumSpy](https://pypi.org/project/numspy/) (Python module) | Retrieve carrier, geographic location, and possible operator for a phone number. Also attempts to query Way2SMS. |
| [SpiderFoot](https://www.spiderfoot.net/) | Passive OSINT automation – queries hundreds of data sources (DNS, search engines, social media, PGP servers, etc.). |
| [theHarvester](https://github.com/laramies/theHarvester) | Gather emails, subdomains, hosts, and employee names from public sources (Google, Bing, crt.sh, etc.). |
| [Subfinder](https://github.com/projectdiscovery/subfinder) | Fast, passive subdomain enumeration using many free APIs (SecurityTrails, Censys, VirusTotal, etc.). |
| [Amass](https://github.com/OWASP/Amass) | OWASP’s comprehensive passive (and optional active) subdomain discovery tool. |
| `whois` | Retrieve registration records for domains, IP addresses, and ASNs. |
| `dig` (DNS lookup) | Query A/AAAA, MX, NS, TXT records for domains and hostnames. |

### 🌐 Network & Infrastructure

| Tool | Purpose |
|------|---------|
| [nmap](https://nmap.org/) | Port scanning, service detection (`-sV`), OS fingerprinting (`-O`), and host discovery (`-sn`). |
| `curl` | HTTP/HTTPS requests – fetch headers and HTML `<title>` from web probes. |
| `jq` | Parse JSON output from OpenStreetMap API to extract location data. |

### 📞 Phone & Identity

| Tool | Purpose |
|------|---------|
| Python + `phonenumbers` | Parse, validate, and format phone numbers; obtain carrier, timezone, number type. |
| Python + `requests` | Used by the NumSpy wrapper to query Way2SMS. |

### ⚔️ Vulnerability Research

| Tool | Purpose |
|------|---------|
| [Metasploit Framework](https://www.metasploit.com/) (`msfconsole`) | Search for known exploits and auxiliary modules based on service fingerprints extracted from nmap logs. |

### 🧰 System Utilities & Support

| Tool | Purpose |
|------|---------|
| `getent` | Find home directory of `SUDO_USER` to locate user‑local binaries. |
| `nproc` | Detect CPU cores for limiting parallel jobs. |
| `timeout` | Enforce time limits on slow tools (Sherlock, Holehe, Amass, etc.). |
| `python3` | Run Python‑based tools and in‑line scripts (NumSpy wrapper). |
| `grep`, `sed`, `awk`, `sort`, `uniq`, `tr` | Text processing, log parsing, and deduplication. |
