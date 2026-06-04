"""VirusTotal enrichment module."""
import requests

VT_BASE = "https://www.virustotal.com/api/v3"
ENDPOINTS = {
    "ip": "ip_addresses",
    "domain": "domains",
    "url": "urls",
    "md5": "files",
    "sha1": "files",
    "sha256": "files",
}


def query(ioc: str, ioc_type: str, api_key: str, timeout: int = 10) -> dict:
    endpoint = ENDPOINTS.get(ioc_type)
    if not endpoint:
        return {"error": f"IOC type '{ioc_type}' not supported by VirusTotal module"}

    if ioc_type == "url":
        import base64
        resource = base64.urlsafe_b64encode(ioc.encode()).decode().strip("=")
    else:
        resource = ioc

    headers = {"x-apikey": api_key}

    try:
        resp = requests.get(f"{VT_BASE}/{endpoint}/{resource}", headers=headers, timeout=timeout)
        if resp.status_code == 404:
            return {"error": "IOC not found in VirusTotal"}
        if resp.status_code == 401:
            return {"error": "Invalid VirusTotal API key"}
        if resp.status_code == 429:
            return {"error": "VirusTotal rate limit exceeded"}
        resp.raise_for_status()

        data = resp.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})

        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "total_engines": sum(stats.values()) if stats else 0,
            "reputation": data.get("reputation"),
            "tags": data.get("tags", []),
            "last_analysis_date": data.get("last_analysis_date"),
            "community_score": data.get("total_votes", {}),
        }
    except requests.RequestException as e:
        return {"error": str(e)}
