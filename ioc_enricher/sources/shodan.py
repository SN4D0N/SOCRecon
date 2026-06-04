"""Shodan enrichment module."""
import requests

SHODAN_BASE = "https://api.shodan.io"


def query(ioc: str, ioc_type: str, api_key: str, timeout: int = 10) -> dict:
    if ioc_type != "ip":
        return {"error": "Shodan host lookup only supports IP addresses"}

    try:
        resp = requests.get(f"{SHODAN_BASE}/shodan/host/{ioc}", params={"key": api_key}, timeout=timeout)
        if resp.status_code == 401:
            return {"error": "Invalid Shodan API key"}
        if resp.status_code == 403:
            return {"error": "Shodan free tier does not permit this lookup"}
        if resp.status_code == 404:
            return {"error": "IP not found in Shodan"}
        if resp.status_code == 429:
            return {"error": "Shodan rate limit exceeded"}
        resp.raise_for_status()

        data = resp.json()
        banners = []
        for item in data.get("data", [])[:5]:
            banners.append({
                "port": item.get("port"),
                "transport": item.get("transport", "tcp"),
                "product": item.get("product", ""),
                "version": item.get("version", ""),
                "cpe": item.get("cpe", []),
            })

        return {
            "ip": data.get("ip_str"),
            "org": data.get("org"),
            "isp": data.get("isp"),
            "asn": data.get("asn"),
            "country": data.get("country_name"),
            "city": data.get("city"),
            "open_ports": data.get("ports", []),
            "hostnames": data.get("hostnames", []),
            "os": data.get("os"),
            "vulns": list(data.get("vulns", {}).keys()),
            "banners": banners,
            "last_update": data.get("last_update"),
        }
    except requests.RequestException as e:
        return {"error": str(e)}
