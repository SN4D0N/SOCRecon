"""Orchestrates concurrent enrichment across all sources."""
import concurrent.futures
from ioc_enricher.config import get_key, get_setting
from ioc_enricher.sources import virustotal, abuseipdb, shodan, urlscan, otx, whois

SOURCE_SUPPORT = {
    "virustotal": ["ip", "domain", "url", "md5", "sha1", "sha256"],
    "abuseipdb":  ["ip"],
    "shodan":     ["ip"],
    "urlscan":    ["url", "domain"],
    "otx":        ["ip", "domain", "url", "md5", "sha1", "sha256"],
    "whois":      ["ip", "domain", "url"],
}

SOURCE_MODULES = {
    "virustotal": virustotal,
    "abuseipdb":  abuseipdb,
    "shodan":     shodan,
    "urlscan":    urlscan,
    "otx":        otx,
    "whois":      whois,
}


def _run_source(name, ioc, ioc_type, config):
    module = SOURCE_MODULES[name]
    timeout = get_setting(config, "timeout", 10)
    if name == "whois":
        return name, module.query(ioc, ioc_type, api_key=None, timeout=timeout)
    api_key = get_key(config, name)
    if not api_key:
        return name, {"error": f"No API key configured for {name}"}
    return name, module.query(ioc, ioc_type, api_key=api_key, timeout=timeout)


def enrich(ioc, ioc_type, config, sources=None):
    applicable = [n for n, types in SOURCE_SUPPORT.items() if ioc_type in types]
    if sources:
        applicable = [s for s in applicable if s in sources]

    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(len(applicable), 1)) as executor:
        futures = {executor.submit(_run_source, name, ioc, ioc_type, config): name for name in applicable}
        for future in concurrent.futures.as_completed(futures):
            name, result = future.result()
            results[name] = result
    return results
