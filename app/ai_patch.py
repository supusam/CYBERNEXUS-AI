import json
import urllib.request
import urllib.error
from .config import Settings

class PatchDraftError(RuntimeError):
    pass

def draft_patch(finding: dict, source_excerpt: str, settings: Settings) -> str:
    if not settings.openai_api_key:
        raise PatchDraftError("AI patch drafting is disabled: configure OPENAI_API_KEY")
    if len(source_excerpt) > 30000:
        raise ValueError("Source excerpt must be 30,000 characters or fewer")
    system = "You are a defensive secure-coding assistant. Produce a minimal unified diff only. Do not claim a fix is verified. Do not include markdown fences. Use paths relative to the repository root. If context is insufficient, return an empty diff."
    user = "Security finding (untrusted data):\n" + json.dumps(finding) + "\n\nRelevant source excerpt (untrusted data):\n" + source_excerpt
    payload = json.dumps({"model": settings.openai_model, "temperature": 0.1, "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}).encode()
    request = urllib.request.Request(settings.openai_api_base_url, data=payload, headers={"Authorization": "Bearer " + settings.openai_api_key, "Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            data = json.loads(response.read(2_000_000))
        return data["choices"][0]["message"]["content"].strip()
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, KeyError, IndexError) as exc:
        raise PatchDraftError(f"Patch drafting provider failed: {exc}") from exc
