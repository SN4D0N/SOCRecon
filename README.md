# SOCRecon

**Threat Intelligence Enrichment Tool for SOC Analysts**

SOCRecon is an AutoRecon-style IOC enrichment tool that takes an IP address, domain, URL, or file hash and simultaneously queries multiple threat intelligence sources, returning a consolidated report in seconds.

Built to cut the time spent switching between browser tabs during alert triage.

---

## Features

- **Concurrent enrichment** — all sources queried simultaneously via threading, not sequentially
- **Auto-detection** — identifies IOC type automatically (IPv4, IPv6, domain, URL, MD5, SHA1, SHA256)
- **Six sources** — VirusTotal, AbuseIPDB, Shodan, URLScan, AlienVault OTX, and Whois
- **Two output modes** — rich colour terminal output or plain text for logging and piping
- **Report saving** — saves plain text reports to disk with timestamp and IOC in the filename
- **Graceful degradation** — a single source failure doesn't kill the run; errors are reported per-source
- **Interactive launcher** — clean ASCII banner interface, loops for multiple IOC lookups per session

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

```bash
python3 socrecon.py
```

SOCRecon will launch the interactive interface, prompt for an IOC, and ask whether to save the report and which output format to use.

### Example session

```
> 185.220.101.34

  Detected: IP — querying all sources...

  VirusTotal    15/91 engines  |  reputation: -25  |  tags: tor
  AbuseIPDB     100% confidence  |  127 reports  |  77 distinct users
  Shodan        Ports: 443, 9001  |  Org: Tor exit infrastructure
  OTX           12 pulses
  Whois         for-privacy.net  |  Registrar: easyDNS
```

Type `q` to quit.

---

## Project Structure

```
SOCRecon/
├── socrecon.py              # Interactive launcher
├── config.yaml              # API keys and settings
├── requirements.txt
└── ioc_enricher/
    ├── detector.py          # IOC type classification
    ├── enricher.py          # Concurrent query orchestration
    ├── reporter.py          # Rich and plain text rendering
    └── sources/
        ├── virustotal.py
        ├── abuseipdb.py
        ├── shodan.py
        ├── urlscan.py
        ├── otx.py
        └── whois.py
```

---

## Roadmap

- [ ] `--json` output flag for SIEM/SOAR integration
- [ ] Bulk IOC input from file (`iocs.txt`)
- [ ] Overall risk score aggregated across all sources
- [ ] MITRE ATT&CK technique mapping from OTX pulse tags
- [ ] GreyNoise integration
- [ ] Web UI

---

## Requirements

- Python 3.10+
- Free API keys for the services listed above

---

*Built as a portfolio project during a career transition into cybersecurity. Feedback and contributions welcome.*
