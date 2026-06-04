"""Whois enrichment module."""
import whois


def query(ioc: str, ioc_type: str, api_key=None, timeout: int = 10) -> dict:
    if ioc_type not in ("domain", "ip", "url"):
        return {"error": "Whois only supports domain, IP, and URL lookups"}

    target = ioc
    if ioc_type == "url":
        from urllib.parse import urlparse
        parsed = urlparse(ioc)
        target = parsed.netloc or parsed.path

    try:
        w = whois.whois(target)

        def safe(val):
            if isinstance(val, list):
                return [str(v) for v in val]
            return str(val) if val else None

        return {
            "domain_name": safe(w.domain_name),
            "registrar": safe(w.registrar),
            "creation_date": safe(w.creation_date),
            "expiration_date": safe(w.expiration_date),
            "updated_date": safe(w.updated_date),
            "name_servers": safe(w.name_servers),
            "status": safe(w.status),
            "emails": safe(w.emails),
            "org": safe(w.org),
            "country": safe(w.country),
            "dnssec": safe(w.dnssec),
        }
    except Exception as e:
        return {"error": str(e)}
