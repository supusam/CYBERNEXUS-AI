import hashlib
import hmac
import json
import shutil
import tempfile
import zipfile
import io
from pathlib import Path
from fastapi import FastAPI, File, Form, Header, HTTPException, UploadFile
from pydantic import BaseModel, Field
from .ai_patch import PatchDraftError, draft_patch
from .audit import record_event
from .config import get_settings
from .osv import OSVError, query_osv
from .patching import PatchError, test_patch_in_docker
from .scanners import ScannerError, run_semgrep
from .security import ScopeError, require_safe_archive_path
from .verify import compare_findings
from .zap import ZapError, run_zap_baseline
from .workflow import router as workflow_router
from .independent import run_independent_engines, compare_independent
from .auth import router as auth_router

settings = get_settings()
app = FastAPI(title="CYBERNEXUS AI", version="1.0.0", description="Defensive security analysis and controlled remediation verification")

def authorize(api_key: str | None) -> None:
    if settings.api_token and not hmac.compare_digest(api_key or "", settings.api_token):
        raise HTTPException(status_code=401, detail="Valid X-API-Key required")

def extract_source_zip(content: bytes, root: Path) -> None:
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as zf:
            infos = zf.infolist()
            if len(infos) > settings.max_files or sum(i.file_size for i in infos) > settings.max_extracted_mb * 1024 * 1024:
                raise HTTPException(413, "Archive exceeds configured expansion limits")
            for info in infos:
                rel = require_safe_archive_path(info.filename)
                dest = root / rel
                if info.is_dir():
                    dest.mkdir(parents=True, exist_ok=True)
                else:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info) as src, dest.open("wb") as out:
                        shutil.copyfileobj(src, out)
    except zipfile.BadZipFile:
        raise HTTPException(400, "Invalid ZIP archive")
    except ScopeError as exc:
        raise HTTPException(400, str(exc))

def read_upload(content: bytes) -> None:
    if len(content) > settings.max_upload_mb * 1024 * 1024:
        raise HTTPException(413, "Upload exceeds configured limit")

class Dependency(BaseModel):
    name: str = Field(min_length=1, max_length=300)
    version: str = Field(min_length=1, max_length=100)
    ecosystem: str = Field(min_length=1, max_length=100)

class DependencyRequest(BaseModel):
    dependencies: list[Dependency] = Field(min_length=1, max_length=500)

class ZapRequest(BaseModel):
    target: str

class PatchDraftRequest(BaseModel):
    finding: dict
    source_excerpt: str = Field(min_length=1, max_length=30000)

class VerificationRequest(BaseModel):
    baseline_findings: list[dict] = Field(max_length=5000)
    baseline_independent_engines: dict | None = None

@app.get("/health")
def health():
    return {"status": "ok", "service": "CYBERNEXUS AI", "version": app.version}

@app.get("/")
def root():
    return {"name": "CYBERNEXUS AI", "version": app.version, "docs": "/docs", "health": "/health"}

@app.post("/scan/source")
async def source_scan(file: UploadFile = File(...), x_api_key: str | None = Header(default=None)):
    authorize(x_api_key)
    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(400, "Upload a source-code ZIP archive")
    content = await file.read(settings.max_upload_mb * 1024 * 1024 + 1)
    read_upload(content)
    try:
        with tempfile.TemporaryDirectory(prefix="cybernexus-source-") as tmp:
            root = Path(tmp)
            extract_source_zip(content, root)
            report = run_semgrep(root, settings)
    except ScannerError as exc:
        raise HTTPException(422, str(exc))
    record_event("source_scan", {"filename": file.filename, "archive_sha256": hashlib.sha256(content).hexdigest(), "finding_count": len(report["findings"])}, settings.audit_dir)
    return report

@app.post("/scan/dependencies")
def dependency_scan(request: DependencyRequest, x_api_key: str | None = Header(default=None)):
    authorize(x_api_key)
    results = []
    for dependency in request.dependencies:
        try:
            results.append(query_osv(dependency.model_dump(), settings))
        except (OSVError, ValueError) as exc:
            raise HTTPException(502, str(exc))
    record_event("dependency_scan", {"packages_checked": len(results), "vulnerabilities_found": sum(len(x["vulnerabilities"]) for x in results)}, settings.audit_dir)
    return {"tool": "OSV", "checked": len(results), "results": results}

@app.post("/scan/zap")
def zap_scan(request: ZapRequest, x_api_key: str | None = Header(default=None)):
    authorize(x_api_key)
    try:
        report = run_zap_baseline(request.target, settings)
    except (ZapError, ScopeError) as exc:
        raise HTTPException(422, str(exc))
    record_event("zap_baseline_scan", {"target": request.target, "exit_code": report["exit_code"]}, settings.audit_dir)
    return report

@app.post("/patch/draft")
def patch_draft(request: PatchDraftRequest, x_api_key: str | None = Header(default=None)):
    authorize(x_api_key)
    try:
        patch = draft_patch(request.finding, request.source_excerpt, settings)
    except (PatchDraftError, ValueError) as exc:
        raise HTTPException(422, str(exc))
    record_event("patch_draft", {"finding_keys": sorted(request.finding.keys()), "patch_sha256": hashlib.sha256(patch.encode()).hexdigest()}, settings.audit_dir)
    return {"patch": patch, "verified": False, "requires_human_review": True}

@app.post("/patch/test")
async def patch_test(
    patch: str = Form(...),
    test_command: str = Form("python -m pytest"),
    source_zip: UploadFile = File(...),
    x_api_key: str | None = Header(default=None),
):
    authorize(x_api_key)
    archive = await source_zip.read(settings.max_upload_mb * 1024 * 1024 + 1)
    read_upload(archive)
    try:
        result = test_patch_in_docker(archive, patch, test_command.split(), settings)
    except (PatchError, ScopeError) as exc:
        raise HTTPException(422, str(exc))
    record_event("patch_test", {"status": result["status"], "patch_sha256": result["patch_sha256"], "test_command": test_command}, settings.audit_dir)
    return result

@app.post("/verify/source")
async def verify_source(
    request: str = Form(...),
    file: UploadFile = File(...),
    x_api_key: str | None = Header(default=None),
):
    authorize(x_api_key)
    try:
        payload = VerificationRequest.model_validate_json(request)
    except Exception as exc:
        raise HTTPException(400, "request must be JSON with baseline_findings") from exc
    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(400, "Upload a source-code ZIP archive")
    content = await file.read(settings.max_upload_mb * 1024 * 1024 + 1)
    read_upload(content)
    try:
        with tempfile.TemporaryDirectory(prefix="cybernexus-verify-") as tmp:
            root = Path(tmp)
            extract_source_zip(content, root)
            fresh = run_semgrep(root, settings)
            independent_fresh = run_independent_engines(root, settings.semgrep_timeout_seconds)
    except ScannerError as exc:
        raise HTTPException(422, str(exc))
    semgrep_comparison = compare_findings(payload.baseline_findings, fresh["findings"])
    semgrep_comparison["tool"] = fresh["tool"]
    semgrep_comparison["tool_version"] = fresh["version"]
    semgrep_comparison["scan_errors"] = fresh["errors"]
    if fresh["errors"]:
        semgrep_comparison["verdict"] = "inconclusive"

    if payload.baseline_independent_engines is None:
        independent_comparison = {
            "verdict": "inconclusive",
            "reason": "baseline_independent_engines is required; a fresh Semgrep scan alone is not independent verification",
            "patched": independent_fresh,
        }
    else:
        independent_comparison = compare_independent(
            payload.baseline_independent_engines, independent_fresh
        )

    result = {
        "verdict": (
            "verified"
            if semgrep_comparison["verdict"] == "fixed" and independent_comparison["verdict"] == "pass"
            else "inconclusive" if semgrep_comparison["verdict"] == "inconclusive" or independent_comparison["verdict"] == "inconclusive"
            else "blocked"
        ),
        "semgrep_verification": semgrep_comparison,
        "independent_verification": independent_comparison,
        "independent_engines": independent_fresh,
        "archive_sha256": hashlib.sha256(content).hexdigest(),
        "verification_method": "Semgrep plus Bandit and/or Trivy, compared against supplied baseline snapshots",
    }
    record_event("multi_engine_source_verification", {
        "verdict": result["verdict"],
        "semgrep_verdict": semgrep_comparison["verdict"],
        "independent_verdict": independent_comparison["verdict"],
        "archive_sha256": result["archive_sha256"],
        "independent_engines_completed": independent_fresh["completed_engine_count"],
    }, settings.audit_dir)
    return result

@app.get("/audit/events")
def audit_events(limit: int = 100, x_api_key: str | None = Header(default=None)):
    authorize(x_api_key)
    path = Path(settings.audit_dir) / "events.jsonl"
    if not path.exists():
        return {"events": []}
    lines = path.read_text(encoding="utf-8").splitlines()[-max(1, min(limit, 1000)):]
    return {"events": [json.loads(line) for line in lines]}


app.include_router(auth_router)
app.include_router(workflow_router)
