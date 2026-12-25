import json
import urllib.request
import urllib.error
from .config import Settings

class OSVError(RuntimeError):
    pass

def query_osv(package: dict, settings: Settings) -> dict:
    required = ("name", "version", "ecosystem")
    if any(not str(package.get(key, "")).strip() for key in required):
        raise ValueError("Each dependency requires name, version, and ecosystem")
    body = json.dumps({"package": {"name": package["name"], "ecosystem": package["ecosystem"]}, "version": package["version"]}).encode()
    request = urllib.request.Request(settings.osv_api_url, data=body, headers={"Content-Type": "application/json", "User-Agent": "CYBERNEXUS-AI/0.8"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=settings.osv_timeout_seconds) as response:
            data = json.loads(response.read(2_000_000))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise OSVError(f"OSV query failed: {exc}") from exc
    return {
        "package": package,
        "vulnerabilities": [
            {
                "id": item.get("id"),
                "summary": item.get("summary", ""),
                "modified": item.get("modified"),
                "published": item.get("published"),
                "references": item.get("references", []),
                "affected": item.get("affected", []),
            } for item in data.get("vulns", [])
        ],
    }
