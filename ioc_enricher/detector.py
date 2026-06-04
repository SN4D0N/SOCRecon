import re

IPV4_RE   = re.compile(r"^((25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(25[0-5]|2[0-4]\d|[01]?\d\d?)$")
IPV6_RE   = re.compile(r"^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$")
MD5_RE    = re.compile(r"^[a-fA-F0-9]{32}$")
SHA1_RE   = re.compile(r"^[a-fA-F0-9]{40}$")
SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
URL_RE    = re.compile(r"^https?://", re.IGNORECASE)
DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")


def detect_ioc_type(ioc: str) -> str:
    ioc = ioc.strip()
    if IPV4_RE.match(ioc) or IPV6_RE.match(ioc):
        return "ip"
    if SHA256_RE.match(ioc):
        return "sha256"
    if SHA1_RE.match(ioc):
        return "sha1"
    if MD5_RE.match(ioc):
        return "md5"
    if URL_RE.match(ioc):
        return "url"
    if DOMAIN_RE.match(ioc):
        return "domain"
    return "unknown"


def is_hash(ioc_type: str) -> bool:
    return ioc_type in ("md5", "sha1", "sha256")


def is_network(ioc_type: str) -> bool:
    return ioc_type in ("ip", "domain", "url")
