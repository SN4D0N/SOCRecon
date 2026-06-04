"""URLScan.io enrichment module."""
import requests

URLSCAN_BASE = "https://urlscan.io/api/v1"


def query(ioc: str, ioc_type: str, api_key: str, timeout: int = 10) -> dict:
    if ioc_type not in ("url", "domain"):
        return {"error": "URLScan only supports URL and domain lookups"}

    headers = {"API-Key": api_key, "Content-Type": "application/json"}
    search_query = f"page.domain:{ioc}" if ioc_type == "domain" else f"page.url:{ioc}"

    try:
        search_resp = requests.get(
            f"{URLSCAN_BASE}/search/",
            headers=headers,
            params={"q": search_query, "size": 1},
            timeout=timeout,
        )
        search_resp.raise_for_status()
        results = search_resp.json().get("results", [])

        if results:
            hit = results[0]
            page = hit.get("page", {})
            verdicts = hit.get("verdicts", {}).get("overall", {})
            return {
                "source": "existing_result",
                "url": page.get("url"),
                "domain": page.get("domain"),
                "ip": page.get("ip"),
                "country": page.get("country"),
                "server": page.get("server"),
                "status": page.get("status"),
                "mime_type": page.get("mimeType"),
                "malicious": verdicts.get("malicious", False),
                "score": verdicts.get("score", 0),
                "categories": verdicts.get("categories", []),
                "tags": verdicts.get("tags", []),
                "result_url": f"https://urlscan.io/result/{hit.get('task', {}).get('uuid', '')}/",
                "scan_time": hit.get("task", {}).get("time"),
            }

        submit_resp = requests.post(
            f"{URLSCAN_BASE}/scan/",
            headers=headers,
            json={"url": ioc if ioc_type == "url" else f"https://{ioc}", "visibility": "public"},
            timeout=timeout,
        )
        if submit_resp.status_code == 400:
            return {"error": "URLScan rejected the submission (invalid URL?)"}
        if submit_resp.status_code == 429:
            return {"error": "URLScan rate limit exceeded"}
        submit_resp.raise_for_status()

        scan_data = submit_resp.json()
        uuid = scan_data.get("uuid")
        return {
            "source": "new_scan_submitted",
            "uuid": uuid,
            "result_url": f"https://urlscan.io/result/{uuid}/",
            "note": "Scan submitted. Results typically available in 30-60 seconds.",
        }
    except requests.RequestException as e:
        return {"error": str(e)}
