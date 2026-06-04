"""
Risk scoring — aggregates signals across all sources into a single score.
Scale: 0–100. Verdict: CLEAN / LOW / MEDIUM / HIGH / CRITICAL
"""

MITRE_KEYWORDS = {
    "T1566": ["phish", "phishing", "spearphish"],
    "T1078": ["valid account", "credential", "brute force", "bruteforce", "password spray"],
    "T1190": ["exploit", "cve", "rce", "remote code"],
    "T1071": ["c2", "command and control", "c&c", "beacon"],
    "T1486": ["ransomware", "encrypt", "ransom"],
    "T1595": ["scan", "scanning", "port scan", "recon"],
    "T1090": ["proxy", "tor", "vpn", "anonymi"],
    "T1110": ["brute", "password", "credential stuffing"],
    "T1041": ["exfil", "data theft", "exfiltration"],
    "T1059": ["powershell", "bash", "shell", "script"],
    "T1105": ["dropper", "downloader", "payload"],
    "T1203": ["exploit kit", "drive-by"],
}

MITRE_NAMES = {
    "T1566": "Phishing",
    "T1078": "Valid Accounts",
    "T1190": "Exploit Public-Facing Application",
    "T1071": "C2 — Application Layer Protocol",
    "T1486": "Data Encrypted for Impact (Ransomware)",
    "T1595": "Active Scanning",
    "T1090": "Proxy / Anonymisation",
    "T1110": "Brute Force",
    "T1041": "Exfiltration Over C2 Channel",
    "T1059": "Command & Scripting Interpreter",
    "T1105": "Ingress Tool Transfer",
    "T1203": "Exploitation for Client Execution",
}


def extract_mitre(results: dict) -> list:
    matched = {}
    otx = results.get("otx", {})
    if "error" in otx:
        return []

    searchable = []
    for pulse in otx.get("pulses", []):
        searchable.append((pulse.get("name") or "").lower())
        for tag in pulse.get("tags", []):
            searchable.append(tag.lower())

    for technique, keywords in MITRE_KEYWORDS.items():
        for text in searchable:
            if any(kw in text for kw in keywords):
                if technique not in matched:
                    matched[technique] = MITRE_NAMES[technique]
                break

    vt_tags = [t.lower() for t in results.get("virustotal", {}).get("tags", [])]
    for technique, keywords in MITRE_KEYWORDS.items():
        if technique not in matched:
            if any(any(kw in tag for kw in keywords) for tag in vt_tags):
                matched[technique] = MITRE_NAMES[technique]

    return [{"id": tid, "name": name} for tid, name in matched.items()]


def calculate_risk(results: dict) -> dict:
    score = 0
    factors = []

    # VirusTotal
    vt = results.get("virustotal", {})
    if "error" not in vt:
        malicious = vt.get("malicious", 0)
        total = vt.get("total_engines", 1)
        reputation = vt.get("reputation", 0) or 0

        if malicious >= 10:
            score += 30
            factors.append(f"VT: {malicious}/{total} engines flagged malicious")
        elif malicious >= 3:
            score += 15
            factors.append(f"VT: {malicious}/{total} engines flagged malicious")
        elif malicious > 0:
            score += 8
            factors.append(f"VT: {malicious}/{total} engines flagged malicious")

        if reputation < -10:
            score += 10
            factors.append(f"VT reputation score: {reputation}")

    # AbuseIPDB
    abuse = results.get("abuseipdb", {})
    if "error" not in abuse:
        confidence = abuse.get("abuse_confidence_score", 0) or 0
        reports = abuse.get("total_reports", 0) or 0

        if confidence >= 75:
            score += 30
            factors.append(f"AbuseIPDB confidence: {confidence}% ({reports} reports)")
        elif confidence >= 40:
            score += 15
            factors.append(f"AbuseIPDB confidence: {confidence}% ({reports} reports)")
        elif confidence > 0:
            score += 5
            factors.append(f"AbuseIPDB confidence: {confidence}%")

    # OTX
    otx = results.get("otx", {})
    if "error" not in otx:
        pulses = otx.get("pulse_count", 0) or 0
        if pulses >= 10:
            score += 15
            factors.append(f"OTX: {pulses} threat pulses")
        elif pulses >= 3:
            score += 8
            factors.append(f"OTX: {pulses} threat pulses")
        elif pulses > 0:
            score += 3
            factors.append(f"OTX: {pulses} threat pulse(s)")

    # VT tags
    vt_tags = [t.lower() for t in vt.get("tags", [])]
    if "tor" in vt_tags:
        score += 5
        factors.append("Tagged as Tor exit node")
    if "malware" in vt_tags:
        score += 10
        factors.append("VT tagged: malware")

    score = min(score, 100)

    if score >= 75:
        verdict, colour = "CRITICAL", "bold red"
    elif score >= 50:
        verdict, colour = "HIGH", "red"
    elif score >= 25:
        verdict, colour = "MEDIUM", "yellow"
    elif score > 0:
        verdict, colour = "LOW", "cyan"
    else:
        verdict, colour = "CLEAN", "bold green"

    return {
        "score": score,
        "verdict": verdict,
        "colour": colour,
        "factors": factors,
        "mitre": extract_mitre(results),
    }
