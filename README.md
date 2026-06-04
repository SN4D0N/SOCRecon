# SOCRecon

**Threat Intelligence Enrichment Tool for SOC Analysts**

SOCRecon is an AutoRecon-style IOC enrichment tool that takes an IP address, domain, URL, or file hash and simultaneously queries multiple threat intelligence sources, returning a consolidated report in seconds — complete with a risk score, verdict, and MITRE ATT&CK technique mapping.

Built to cut the time spent switching between browser tabs during alert triage.

---

## Features

- **Concurrent enrichment** — all sources queried simultaneously, not sequentially
- **Auto-detection** — identifies IOC type automatically (IPv4, IPv6, domain, URL, MD5, SHA1, SHA256)
- **Risk scoring** — aggregated 0–100 score with CLEAN / LOW / MEDIUM / HIGH / CRITICAL verdict
- **MITRE ATT&CK mapping** — automatically extracts techniques from OTX pulse data and VirusTotal tags
- **Six sources** — VirusTotal, AbuseIPDB, Shodan, URLScan, AlienVault OTX, and Whois
- **Three output modes** — rich colour terminal, plain text, or JSON
- **Bulk input** — process a list of IOCs from a file in one run
- **Report saving** — timestamped plain text reports saved to disk
- **Graceful degradation** — source failures are reported per-source, the run continues

---

## Sources

| Source          | IP | Domain | URL | Hash |
|----------------|:--:|:------:|:---:|:----:|
| VirusTotal     | ✓  | ✓      | ✓   | ✓    |
| AbuseIPDB      | ✓  |        |     |      |
| Shodan         | ✓  |        |     |      |
| URLScan        |    | ✓      | ✓   |      |
| AlienVault OTX | ✓  | ✓      | ✓   | ✓    |
| Whois          | ✓  | ✓      | ✓   |      |

---

## Setup

### 1. Clone the repository

```bash
git clone https://github.com/SN4D0N/SOCRecon.git
cd SOCRecon
```

### 2. Install dependencies

```bash
pip3 install -r requirements.txt
```

### 3. Configure API keys

Open `config.yaml` and add your API keys:

```yaml
api_keys:
  virustotal: "YOUR_VT_API_KEY"
  abuseipdb:  "YOUR_ABUSEIPDB_API_KEY"
  shodan:     "YOUR_SHODAN_API_KEY"
  urlscan:    "YOUR_URLSCAN_API_KEY"
  otx:        "YOUR_OTX_API_KEY"
```

All services offer free tier accounts. Whois requires no key.

| Service | Registration |
|--------|-------------|
| VirusTotal | https://www.virustotal.com/gui/join-us |
| AbuseIPDB | https://www.abuseipdb.com/register |
| Shodan | https://account.shodan.io/register |
| URLScan | https://urlscan.io/user/signup |
| AlienVault OTX | https://otx.alienvault.com/accounts/signup |

---

## Usage

### Interactive mode

```bash
python3 socrecon.py
```

Launches the banner interface. Enter an IOC when prompted, choose output options, and SOCRecon queries all applicable sources concurrently.

### Single IOC via CLI

```bash
python3 socrecon.py 185.220.101.34
python3 socrecon.py 185.220.101.34 --save
python3 socrecon.py 185.220.101.34 --plain
python3 socrecon.py 185.220.101.34 --json
```

### Bulk input from file

Create a plain text file with one IOC per line (lines starting with `#` are ignored):

```
# Suspicious IPs from firewall logs
185.220.101.34
185.220.101.1
8.8.8.8
```

Then run:

```bash
python3 socrecon.py --file iocs.txt
python3 socrecon.py --file iocs.txt --save
```

### Flags

| Flag | Description |
|------|-------------|
| `--file FILE` | Process a list of IOCs from a file |
| `--plain` | Plain text output instead of rich terminal |
| `--json` | JSON output for piping into other tools |
| `--save` | Save report to `./reports/` |
| `--config FILE` | Use a custom config file |

---

## Output

Each report includes:

- **Risk Assessment** — score out of 100, verdict, contributing factors, and any MITRE ATT&CK techniques detected
- **VirusTotal** — engine detections, reputation score, community votes, tags
- **AbuseIPDB** — abuse confidence score, total reports, ISP, country, usage type
- **Shodan** — open ports, service banners, CVEs, org, ASN
- **URLScan** — verdict, screenshot link, server info, categories
- **AlienVault OTX** — pulse count, linked threat campaigns, passive DNS
- **Whois** — registrar, creation date, nameservers, DNSSEC

---

## Project Structure

```
SOCRecon/
├── socrecon.py                  # Entry point — interactive, CLI, and bulk modes
├── config.yaml                  # API keys and settings
├── requirements.txt
└── ioc_enricher/
    ├── detector.py              # IOC type classification
    ├── enricher.py              # Concurrent query orchestration
    ├── scorer.py                # Risk scoring and MITRE ATT&CK mapping
    ├── reporter.py              # Rich, plain text, and JSON rendering
    └── sources/
        ├── virustotal.py
        ├── abuseipdb.py
        ├── shodan.py
        ├── urlscan.py
        ├── otx.py
        └── whois.py
```

---

## Requirements

- Python 3.10+
- Free API keys for the services listed above

---

*Built as a portfolio project during a career transition into cybersecurity.*
