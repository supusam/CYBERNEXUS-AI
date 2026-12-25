import hashlib
import io
import json
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
import zipfile

from fastapi import APIRouter, File, Form, Header, HTTPException, UploadFile
from pydantic import BaseModel, Field

from .ai_patch import PatchDraftError, draft_patch
from .audit import record_event, verify_audit_chain
from .config import get_settings
from .osv import OSVError, query_osv
from .patching import PatchError, test_patch_in_docker
from .scanners import ScannerError, run_semgrep
from .security import ScopeError, require_safe_archive_path
from .verify import compare_findings
from .zap import ZapError, run_zap_baseline
from .auth import current_user, require_roles
from .independent import run_independent_engines, compare_independent
from .report_signing import signed_envelope

router = APIRouter(tags=["unified-workflow"])
settings = get_settings()


def _authorize(api_key: str | None) -> None:
    import hmac
    if settings.api_token and not hmac.compare_digest(api_key or "", settings.api_token):
        raise HTTPException(status_code=401, detail="Valid X-API-Key required")


def _extract(archive: bytes, root: Path) -> None:
    if len(archive) > settings.max_upload_mb * 1024 * 1024:
        raise HTTPException(413, "Upload exceeds configured limit")
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as zf:
            infos = zf.infolist()
            if len(infos) > settings.max_files or sum(i.file_size for i in infos) > settings.max_extracted_mb * 1024 * 1024:
                raise HTTPException(413, "Archive exceeds configured expansion limits")
            for info in infos:
                rel = require_safe_archive_path(info.filename)
                target = root / rel
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info) as src, target.open("wb") as dst:
                        shutil.copyfileobj(src, dst)
    except zipfile.BadZipFile as exc:
        raise HTTPException(400, "Invalid ZIP archive") from exc
    except ScopeError as exc:
        raise HTTPException(400, str(exc)) from exc


def _save_report(report: dict) -> None:
    directory = Path(settings.audit_dir) / "workflows"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / (report["workflow_id"] + ".json")
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
    temporary.replace(path)


def _load_report(workflow_id: str) -> dict:
    if not workflow_id or any(c not in "0123456789abcdef-" for c in workflow_id.lower()):
        raise HTTPException(400, "Invalid workflow ID")
    path = Path(settings.audit_dir) / "workflows" / (workflow_id + ".json")
    if not path.is_file():
        raise HTTPException(404, "Workflow report not found")
    return json.loads(path.read_text(encoding="utf-8"))


def _source_excerpt(root: Path, finding: dict) -> str:
    raw_path = str(finding.get("path") or "")
    if not raw_path:
        raise ValueError("Selected finding has no source path")
    safe = Path(require_safe_archive_path(raw_path))
    target = (root / safe).resolve()
    if root.resolve() not in target.parents or not target.is_file():
        raise ValueError("Selected finding source file is unavailable or outside the workspace")
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    start = max(1, int((finding.get("start") or {}).get("line") or 1))
    end = max(start, int((finding.get("end") or {}).get("line") or start))
    first = max(1, start - 12)
    last = min(len(lines), max(end + 12, first + 24))
    return "\n".join(f"{number}: {lines[number - 1]}" for number in range(first, last + 1))


def _apply_for_verification(root: Path, patch: str) -> None:
    # Applying a diff does not execute project code. A fresh repository makes git apply
    # enforce its normal path checks; unsafe-paths is deliberately not enabled.
    init = subprocess.run(["git", "init", "-q"], cwd=root, capture_output=True, text=True, timeout=10)
    if init.returncode:
        raise RuntimeError("Could not initialise isolated verification workspace")
    check = subprocess.run(["git", "apply", "--check", "-"], input=patch, cwd=root, capture_output=True, text=True, timeout=20)
    if check.returncode:
        raise RuntimeError("Patch could not be reapplied for verification: " + check.stderr[-1000:])
    applied = subprocess.run(["git", "apply", "-"], input=patch, cwd=root, capture_output=True, text=True, timeout=20)
    if applied.returncode:
        raise RuntimeError("Patch application for verification failed: " + applied.stderr[-1000:])


def _osv_results(dependencies: list[dict]) -> list[dict]:
    results = []
    for item in dependencies:
        results.append(query_osv(item, settings))
    return results


def run_unified_workflow(archive: bytes, dependencies: list[dict], finding_index: int, actor: dict, zap_target: str | None = None) -> dict:
    workflow_id = str(uuid4())
    created = datetime.now(timezone.utc).isoformat()
    archive_hash = hashlib.sha256(archive).hexdigest()
    report = {
        "workflow_id": workflow_id,
        "created_at_utc": created,
        "updated_at_utc": created,
        "product": "CYBERNEXUS AI",
        "version": "1.0.0",
        "created_by": {"user_id": actor["user_id"], "username": actor["username"]},
        "status": "started",
        "source_archive_sha256": archive_hash,
        "stages": {},
        "human_approval": {"required": True, "approved": False, "deployment_performed": False},
    }

    with tempfile.TemporaryDirectory(prefix="cybernexus-v1-workflow-") as tmp:
        root = Path(tmp) / "source"
        root.mkdir()
        _extract(archive, root)

        initial = run_semgrep(root, settings)
        report["stages"]["identify"] = {
            "tool": initial["tool"], "version": initial["version"],
            "finding_count": len(initial["findings"]), "errors": initial["errors"],
        }
        report["baseline_findings"] = initial["findings"]
        independent_baseline = run_independent_engines(root, settings.semgrep_timeout_seconds)
        report["stages"]["independent_baseline"] = independent_baseline
        if zap_target:
            try:
                report["stages"]["authorized_web_scan"] = run_zap_baseline(zap_target, settings)
            except (ZapError, ScopeError) as exc:
                report["stages"]["authorized_web_scan"] = {"status": "failed", "error": str(exc)}
        if initial["errors"]:
            report["status"] = "inconclusive"
            report["reason"] = "Initial Semgrep scan returned errors"
        elif not initial["findings"]:
            report["status"] = "no_findings"
            report["reason"] = "No Semgrep findings were available for patch proposal"
        else:
            if finding_index < 0 or finding_index >= len(initial["findings"]):
                raise ValueError(f"finding_index must be between 0 and {len(initial['findings']) - 1}")
            dependency_results = _osv_results(dependencies)
            report["stages"]["dependency_scan"] = {
                "tool": "OSV", "checked": len(dependency_results),
                "vulnerability_count": sum(len(x["vulnerabilities"]) for x in dependency_results),
                "results": dependency_results,
            }
            selected = initial["findings"][finding_index]
            excerpt = _source_excerpt(root, selected)
            patch = draft_patch(selected, excerpt, settings)
            report["stages"]["propose_fix"] = {
                "finding_index": finding_index,
                "patch": patch,
                "patch_sha256": hashlib.sha256(patch.encode()).hexdigest(),
                "requires_human_review": True,
            }
            if not patch.strip():
                report["status"] = "inconclusive"
                report["reason"] = "AI returned an empty patch"
            else:
                test_result = test_patch_in_docker(archive, patch, ["python", "-m", "pytest"], settings)
                report["stages"]["test"] = test_result
                if test_result["status"] != "tests_passed":
                    report["status"] = "tests_failed_or_inconclusive"
                    report["reason"] = "Patch did not pass the isolated regression-test stage"
                else:
                    verify_root = Path(tmp) / "verification-source"
                    verify_root.mkdir()
                    _extract(archive, verify_root)
                    _apply_for_verification(verify_root, patch)
                    fresh = run_semgrep(verify_root, settings)
                    comparison = compare_findings(initial["findings"], fresh["findings"])
                    independent_patched = run_independent_engines(verify_root, settings.semgrep_timeout_seconds)
                    independent_comparison = compare_independent(independent_baseline, independent_patched)
                    if fresh["errors"]:
                        comparison["verdict"] = "inconclusive"
                    comparison["tool"] = fresh["tool"]
                    comparison["tool_version"] = fresh["version"]
                    comparison["scan_errors"] = fresh["errors"]
                    comparison["verification_scope"] = "fresh post-patch Semgrep scan in a separate clean workspace"
                    comparison["independent_engine"] = independent_comparison.get("independent_engine", False)
                    comparison["independent_engines"] = independent_comparison
                    report["stages"]["independent_verification"] = comparison
                    if comparison["verdict"] == "fixed" and independent_comparison["verdict"] == "pass":
                        report["status"] = "ready_for_human_approval"
                    else:
                        report["status"] = "verification_blocked"
                        report["reason"] = "Verification found unresolved issues, regressions, or scan errors"

    report["updated_at_utc"] = datetime.now(timezone.utc).isoformat()
    _save_report(report)
    record_event("unified_workflow_completed", {
        "workflow_id": workflow_id, "status": report["status"],
        "source_archive_sha256": archive_hash,
        "patch_sha256": (report.get("stages", {}).get("propose_fix") or {}).get("patch_sha256"),
    }, settings.audit_dir)
    return report


class ApprovalRequest(BaseModel):
    decision: str = Field(pattern="^APPROVE FOR DEPLOYMENT$")


@router.post("/workflow/run")
async def workflow_run(
    source_zip: UploadFile = File(...),
    finding_index: int = Form(0, ge=0),
    dependencies_json: str = Form("[]"),
    zap_target: str | None = Form(None),
    authorization: str | None = Header(default=None),
):
    actor = current_user(authorization)
    require_roles(actor, "maker", "admin")
    if not source_zip.filename or not source_zip.filename.lower().endswith(".zip"):
        raise HTTPException(400, "Upload a source-code ZIP archive")
    archive = await source_zip.read(settings.max_upload_mb * 1024 * 1024 + 1)
    try:
        dependencies = json.loads(dependencies_json)
        if not isinstance(dependencies, list) or len(dependencies) > 500:
            raise ValueError("dependencies_json must be a JSON array of at most 500 packages")
        for item in dependencies:
            if not isinstance(item, dict) or any(not str(item.get(k, "")).strip() for k in ("name", "version", "ecosystem")):
                raise ValueError("Each dependency requires name, version, and ecosystem")
        return run_unified_workflow(archive, dependencies, finding_index, actor, zap_target)
    except (ScannerError, PatchDraftError, PatchError, OSVError, ZapError, ValueError, ScopeError, RuntimeError) as exc:
        raise HTTPException(422, str(exc)) from exc


@router.get("/workflow/{workflow_id}/report")
def workflow_report(workflow_id: str, authorization: str | None = Header(default=None)):
    current_user(authorization)
    return _load_report(workflow_id)


@router.get("/workflow/{workflow_id}/report/signed")
def workflow_report_signed(workflow_id: str, authorization: str | None = Header(default=None)):
    current_user(authorization)
    report = _load_report(workflow_id)
    events_path = Path(settings.audit_dir) / "events.jsonl"
    events = []
    if events_path.is_file():
        for line_number, line in enumerate(events_path.read_text(encoding="utf-8").splitlines(), start=1):
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise HTTPException(409, f"Audit log is malformed at line {line_number}") from exc
    integrity = verify_audit_chain(events)
    if not integrity["valid"]:
        raise HTTPException(409, "Audit chain integrity verification failed; report will not be signed")
    report["audit_chain"] = {"integrity": integrity, "events": events}
    return signed_envelope(report)

@router.post("/workflow/{workflow_id}/approve")
def workflow_approve(workflow_id: str, request: ApprovalRequest, authorization: str | None = Header(default=None)):
    checker = current_user(authorization)
    require_roles(checker, "approver", "admin")
    report = _load_report(workflow_id)
    maker_id = (report.get("created_by") or {}).get("user_id")
    if not maker_id:
        raise HTTPException(409, "Approval blocked: workflow has no recorded maker identity")
    if maker_id == checker["user_id"]:
        raise HTTPException(403, "Maker-checker separation: the workflow creator cannot approve their own workflow")
    if report.get("status") != "ready_for_human_approval":
        raise HTTPException(409, "Approval blocked: workflow has not passed testing and verification")
    if report.get("human_approval", {}).get("approved"):
        raise HTTPException(409, "This workflow already has an approval record")
    approval = {
        "required": True,
        "approved": True,
        "approver": checker["username"],
        "approver_user_id": checker["user_id"],
        "approved_at_utc": datetime.now(timezone.utc).isoformat(),
        "decision": request.decision,
        "deployment_performed": False,
        "note": "Approval recorded only. CYBERNEXUS AI does not deploy code.",
    }
    report["human_approval"] = approval
    report["status"] = "human_approved_not_deployed"
    report["updated_at_utc"] = approval["approved_at_utc"]
    _save_report(report)
    record_event("human_deployment_approval_recorded", {
        "workflow_id": workflow_id, "approver": checker["username"], "approver_user_id": checker["user_id"],
        "patch_sha256": report["stages"]["propose_fix"]["patch_sha256"],
        "deployment_performed": False,
    }, settings.audit_dir)
    return report
