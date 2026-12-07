# ReconKit

Modular, CLI-driven web reconnaissance and OSINT automation framework built in Python.

## Features

- **Plugin-Based Architecture:** Drop-in modules inheriting from `BaseModule` orchestrated by `ReconEngine`.
- **DNS Enumeration (`dns`):** Queries `A`, `AAAA`, `MX`, `NS`, and `TXT` records using `dnspython`.
- **Subdomain Discovery (`subdomain_passive`, `subdomain_bruteforce`):** Combines Certificate Transparency (`crt.sh`) passive lookups with concurrent wordlist bruteforcing and automatic wildcard DNS filtering.
- **TCP Port Scanning (`port_scan`):** Concurrent TCP connect scanner with service identification and banner grabbing.
- **HTTP/HTTPS Probing (`http`):** Captures status codes, redirect destinations, page titles, server headers, and basic technology fingerprints via `httpx` and `BeautifulSoup`.
- **OSINT Harvesting (`osint`):** Retrieves WHOIS registration metadata and extracts public email addresses.
- **Structured Reporting:** Displays a Rich terminal summary table and exports unified JSON and flattened CSV reports.

## Installation

```bash
git clone [https://github.com/brainaicwowo/reconkit.git](https://github.com/brainaicwowo/reconkit.git)
cd reconkit
python3 -m venv venv
source venv/bin/activate
pip install -e .
