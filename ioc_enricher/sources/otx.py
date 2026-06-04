"""AlienVault OTX enrichment module."""
import requests

OTX_BASE = "https://otx.alienvault.com/api/v1/indicators"
OTX_TYPE_MAP = {
    "ip":     ("IPv4",   ["general", "reputation", "geo", "malware", "passive_dns"]),
    "domain": ("domain", ["general", "geo", "malware", "passive_dns", "whois"]),
    "url":    ("url",    ["general", "url_list"]),
    "md5":    ("file",   ["general", "analysis"]),
    "sha1":   ("file",   ["general", "analysis"]),
    "sha256": ("file",   ["general", "analysis"]),
}


def query(ioc: str, ioc_type: str, api_key: str, timeout: int = 10) -> dict:
    if ioc_type not in OTX_TYPE_MAP:
        return {"error": f"IOC type '{ioc_type}' not supported by OTX module"}

    otx_type, sections = OTX_TYPE_MAP[ioc_type]
    headers = {"X-OTX-API-KEY": api_key}
    collected = {}

    for section in sections:
        try:
            resp = requests.get(
                f"{OTX_BASE}/{otx_type}/{ioc}/{section}",
                headers=headers,
                timeout=timeout,
            )
            if resp.status_code == 404:
                collected[section] = {"not_found": True}
                continue
            if resp.status_code == 403:
                return {"error": "Invalid OTX API key"}
            resp.raise_for_status()
            collected[section] = resp.json()
        except requests.RequestException as e:
            collected[section] = {"error": str(e)}

    general = collected.get("general", {})
    pulse_info = general.get("pulse_info", {})
    pulses = pulse_info.get("pulses", [])
    pulse_summary = [
        {"name": p.get("name"), "author": p.get("author_name"), "tags": p.get("tags", []), "created": p.get("created")}
        for p in pulses[:5]
    ]

    passive_dns = []
    for record in collected.get("passive_dns", {}).get("passive_dns", [])[:5]:
        passive_dns.append({
            "hostname": record.get("hostname"),
            "address": record.get("address"),
            "first": record.get("first"),
            "last": record.get("last"),
        })

    return {
        "pulse_count": pulse_info.get("count", 0),
        "pulses": pulse_summary,
        "reputation": collected.get("reputation", {}).get("reputation"),
        "country": general.get("country_name"),
        "asn": general.get("asn"),
        "passive_dns": passive_dns,
        "malware_samples": len(collected.get("malware", {}).get("data", [])),
    }
