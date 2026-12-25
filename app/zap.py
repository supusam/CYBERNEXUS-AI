import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from .config import Settings
from .security import validate_target

class ZapError(RuntimeError):
    pass

def run_zap_baseline(target: str, settings: Settings) -> dict:
    validate_target(target, settings.allowed_hosts)
    executable = shutil.which(settings.zap_baseline_bin)
    if not executable:
        raise ZapError("OWASP ZAP baseline script not found. Install ZAP or configure ZAP_BASELINE_BIN.")
    with tempfile.TemporaryDirectory(prefix="cybernexus-zap-") as tmp:
        report = Path(tmp) / "zap.json"
        command = [executable, "-t", target, "-J", str(report), "-I"]
        try:
            proc = subprocess.run(command, capture_output=True, text=True, timeout=settings.zap_timeout_seconds, check=False)
        except subprocess.TimeoutExpired as exc:
            raise ZapError("ZAP scan timed out") from exc
        data = {}
        if report.exists():
            try:
                data = json.loads(report.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                data = {"parse_error": True}
        if proc.returncode not in (0, 1, 2):
            raise ZapError(f"ZAP failed ({proc.returncode}): {proc.stderr[-1000:]}")
        return {"tool": "owasp-zap-baseline", "target": target, "exit_code": proc.returncode, "report": data, "stderr_tail": proc.stderr[-2000:]}
