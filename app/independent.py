"""Independent verification engines. Missing engines make the result inconclusive."""
import json, shutil, subprocess
from pathlib import Path

def _run(command: list[str], cwd: Path, timeout: int):
    try:
        proc=subprocess.run(command,cwd=cwd,capture_output=True,text=True,timeout=timeout)
        return {"status":"completed" if proc.returncode in (0,1) else "error",
                "exit_code":proc.returncode,"stdout":proc.stdout[-12000:],"stderr":proc.stderr[-4000:]}
    except FileNotFoundError:
        return {"status":"unavailable","reason":command[0]+" is not installed"}
    except subprocess.TimeoutExpired:
        return {"status":"timeout","reason":"engine exceeded timeout"}

def _bandit(root: Path, timeout: int):
    files=list(root.rglob("*.py"))
    if not files:
        return {"engine":"Bandit","status":"not_applicable","findings":[]}
    result=_run(["bandit","-r",str(root),"-f","json","-q"],root,timeout)
    if result["status"]!="completed":
        return {"engine":"Bandit",**result,"findings":[]}
    try:
        data=json.loads(result["stdout"] or "{}")
        findings=[{"id":x.get("test_id"),"path":x.get("filename"),"line":x.get("line_number"),
                   "severity":x.get("issue_severity"),"confidence":x.get("issue_confidence"),
                   "message":x.get("issue_text")} for x in data.get("results",[])]
        return {"engine":"Bandit","status":"completed","version":_version("bandit"),"findings":findings}
    except json.JSONDecodeError:
        return {"engine":"Bandit","status":"error","reason":"Bandit returned invalid JSON","findings":[]}

def _version(binary: str):
    try:
        p=subprocess.run([binary,"--version"],capture_output=True,text=True,timeout=5)
        return (p.stdout or p.stderr).strip()[:200]
    except Exception:
        return "unknown"

def _trivy(root: Path, timeout: int):
    if not shutil.which("trivy"):
        return {"engine":"Trivy","status":"unavailable","reason":"trivy is not installed","findings":[]}
    result=_run(["trivy","fs","--quiet","--format","json","--scanners","vuln,misconfig,secret",str(root)],root,timeout)
    if result["status"]!="completed":
        return {"engine":"Trivy",**result,"findings":[]}
    try:
        data=json.loads(result["stdout"] or "{}")
        findings=[]
        for target in data.get("Results",[]) or []:
            for group in ("Vulnerabilities","Misconfigurations","Secrets"):
                for item in target.get(group,[]) or []:
                    findings.append({"id":item.get("VulnerabilityID") or item.get("ID") or item.get("RuleID"),
                      "path":target.get("Target"),"severity":item.get("Severity"),
                      "message":item.get("Title") or item.get("Message") or item.get("Description","")[:300]})
        return {"engine":"Trivy","status":"completed","version":_version("trivy"),"findings":findings}
    except json.JSONDecodeError:
        return {"engine":"Trivy","status":"error","reason":"Trivy returned invalid JSON","findings":[]}

def _fingerprint(item: dict) -> str:
    return "|".join(str(item.get(k,"")).strip().lower() for k in ("id","path","message"))

def run_independent_engines(root: Path, timeout: int = 120) -> dict:
    engines=[_bandit(root,timeout),_trivy(root,timeout)]
    active=[e for e in engines if e["status"]=="completed"]
    return {"engines":engines,"completed_engine_count":len(active),
            "findings":[{"engine":e["engine"],**f} for e in active for f in e["findings"]],
            "status":"completed" if len(active) >= 1 else "inconclusive",
            "note":"Bandit and Trivy are distinct from Semgrep. Not-applicable or unavailable engines are disclosed."}

def compare_independent(baseline: dict, patched: dict) -> dict:
    if baseline["status"]!="completed" or patched["status"]!="completed":
        return {"verdict":"inconclusive","baseline":baseline,"patched":patched,
                "reason":"At least one independent engine must complete on both baseline and patched workspaces"}
    base={e["engine"]:e for e in baseline["engines"] if e["status"]=="completed"}
    after={e["engine"]:e for e in patched["engines"] if e["status"]=="completed"}
    common=set(base)&set(after)
    if not common:
        return {"verdict":"inconclusive","baseline":baseline,"patched":patched,"reason":"No same independent engine completed both passes"}
    deltas={}
    new_total=0
    for name in sorted(common):
        before={_fingerprint(x) for x in base[name]["findings"]}
        current={_fingerprint(x) for x in after[name]["findings"]}
        new=sorted(current-before)
        new_total+=len(new)
        deltas[name]={"baseline_count":len(before),"patched_count":len(current),
                      "new_finding_fingerprints":new,"new_count":len(new)}
    return {"verdict":"pass" if new_total==0 else "regression","engines":deltas,
            "independent_engine":True,"new_finding_count":new_total,
            "note":"Pass means no new findings from the independent engines; it does not mean the repository is vulnerability-free."}
