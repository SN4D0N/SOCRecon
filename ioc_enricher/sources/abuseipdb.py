"""AbuseIPDB enrichment module."""
import requests

ABUSEIPDB_BASE = "https://api.abuseipdb.com/api/v2"


def query(ioc: str, ioc_type: str, api_key: str, timeout: int = 10) -> dict:
    if ioc_type != "ip":
        return {"error": "AbuseIPDB only supports IP address lookups"}

    headers = {"Key": api_key, "Accept": "application/json"}
    params = {"ipAddress": ioc, "maxAgeInDays": 90, "verbose": True}

    try:
        resp = requests.get(f"{ABUSEIPDB_BASE}/check", headers=headers, params=params, timeout=timeout)
        if resp.status_code == 401:
            return {"error": "Invalid AbuseIPDB API key"}
        if resp.status_code == 429:
            return {"error": "AbuseIPDB rate limit exceeded"}
        resp.raise_for_status()

        data = resp.json().get("data", {})
        return {
            "abuse_confidence_score": data.get("abuseConfidenceScore"),
            "is_public": data.get("isPublic"),
            "ip_version": data.get("ipVersion"),
            "is_whitelisted": data.get("isWhitelisted"),
            "country_code": data.get("countryCode"),
            "isp": data.get("isp"),
            "domain": data.get("domain"),
            "usage_type": data.get("usageType"),
            "total_reports": data.get("totalReports"),
            "num_distinct_users": data.get("numDistinctUsers"),
            "last_reported_at": data.get("lastReportedAt"),
        }
    except requests.RequestException as e:
        return {"error": str(e)}
