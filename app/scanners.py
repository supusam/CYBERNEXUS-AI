import json
import shutil
import subprocess
from pathlib import Path
from .config import Settings

class ScannerError(RuntimeError):
    pass

def run_semgrep(root: Path, settings: Settings) -> dict:
    executable = shutil.which(settings.semgrep_bin)
    if not executable:
        raise ScannerError("Semgrep is not installed. Install it with: pip install semgrep")
    command = [executable, "scan", "--config", settings.semgrep_config, "--json", "--metrics=off", str(root)]
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=settings.semgrep_timeout_seconds, check=False)
    except subprocess.TimeoutExpired as exc:
        raise ScannerError("Semgrep scan timed out") from exc
    try:
        report = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise ScannerError(f"Semgrep returned invalid JSON: {proc.stderr[-1000:]}") from exc
    if proc.returncode not in (0, 1):
        raise ScannerError(f"Semgrep failed ({proc.returncode}): {proc.stderr[-1000:]}")
    return {
        "tool": "semgrep",
        "version": _version(executable),
        "findings": report.get("results", []),
        "errors": report.get("errors", []),
    }

def _version(executable: str) -> str:
    try:
        result = subprocess.run([executable, "--version"], capture_output=True, text=True, timeout=5)
        return result.stdout.strip()[:200]
    except Exception:
        return "unknown"
