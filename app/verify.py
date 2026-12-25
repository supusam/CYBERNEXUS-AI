def _fingerprint(item: dict) -> tuple[str, str, str]:
    extra = item.get("extra") or {}
    return (
        str(item.get("check_id") or item.get("rule_id") or ""),
        str(item.get("path") or ""),
        str(extra.get("message") or item.get("message") or "").strip(),
    )

def compare_findings(baseline: list[dict], current: list[dict]) -> dict:
    baseline_map = {_fingerprint(item): item for item in baseline}
    current_map = {_fingerprint(item): item for item in current}
    unresolved_keys = baseline_map.keys() & current_map.keys()
    fixed_keys = baseline_map.keys() - current_map.keys()
    new_keys = current_map.keys() - baseline_map.keys()
    fixed = [baseline_map[key] for key in sorted(fixed_keys)]
    unresolved = [current_map[key] for key in sorted(unresolved_keys)]
    new_findings = [current_map[key] for key in sorted(new_keys)]
    verdict = "fixed" if not unresolved and not new_findings else ("regression" if new_findings else "unresolved")
    return {
        "verdict": verdict,
        "fixed": fixed,
        "unresolved": unresolved,
        "new_findings": new_findings,
        "baseline_count": len(baseline),
        "current_count": len(current),
        "verification_method": "fresh Semgrep scan compared by rule, path, and message; manual review remains required",
    }
