import hashlib
import io
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path
from .config import Settings
from .security import require_safe_archive_path

class PatchError(RuntimeError):
    pass

def _extract_archive(archive: bytes, workspace: Path, settings: Settings) -> None:
    if len(archive) > settings.max_upload_mb * 1024 * 1024:
        raise PatchError("Upload exceeds configured size limit")
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as zf:
            infos = zf.infolist()
            if len(infos) > settings.max_files:
                raise PatchError("Archive contains too many files")
            if sum(i.file_size for i in infos) > settings.max_extracted_mb * 1024 * 1024:
                raise PatchError("Expanded archive exceeds configured size limit")
            for info in infos:
                safe = require_safe_archive_path(info.filename)
                if info.is_dir():
                    (workspace / safe).mkdir(parents=True, exist_ok=True)
                    continue
                destination = workspace / safe
                destination.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, destination.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
    except zipfile.BadZipFile as exc:
        raise PatchError("Source upload must be a valid ZIP archive") from exc

def test_patch_in_docker(archive: bytes, patch: str, test_command: list[str], settings: Settings) -> dict:
    if not patch.strip() or len(patch) > 1_000_000:
        raise PatchError("Patch must be non-empty and no larger than 1 MB")
    allowed = {("python", "-m", "pytest"), ("pytest",)}
    if tuple(test_command) not in allowed:
        raise PatchError("Only Python pytest commands are enabled in this beta: python -m pytest or pytest")
    docker = shutil.which(settings.docker_bin)
    if not docker:
        raise PatchError("Docker CLI is not installed on the API host")
    with tempfile.TemporaryDirectory(prefix="cybernexus-patch-") as tmp:
        root = Path(tmp) / "workspace"
        root.mkdir()
        _extract_archive(archive, root, settings)
        patch_file = Path(tmp) / "change.patch"
        patch_file.write_text(patch, encoding="utf-8")
        digest = hashlib.sha256(patch.encode()).hexdigest()
        common = [docker, "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=128m", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "128", "--memory", "1g", "--cpus", "1"]
        apply_cmd = common + ["-v", f"{root}:/workspace:rw", "-v", f"{patch_file}:/tmp/change.patch:ro", "-w", "/workspace", settings.patch_test_image, "sh", "-lc", "git init -q && git apply --check /tmp/change.patch && git apply /tmp/change.patch"]
        try:
            apply = subprocess.run(apply_cmd, capture_output=True, text=True, timeout=settings.patch_timeout_seconds, check=False)
        except subprocess.TimeoutExpired:
            return {"status": "inconclusive", "patch_sha256": digest, "reason": "patch_application_timeout"}
        if apply.returncode != 0:
            return {"status": "patch_rejected", "patch_sha256": digest, "exit_code": apply.returncode, "stderr": apply.stderr[-3000:]}
        test_cmd = common + ["-v", f"{root}:/workspace:rw", "-w", "/workspace", settings.patch_test_image, *test_command]
        try:
            result = subprocess.run(test_cmd, capture_output=True, text=True, timeout=settings.patch_timeout_seconds, check=False)
        except subprocess.TimeoutExpired:
            return {"status": "inconclusive", "patch_sha256": digest, "reason": "test_timeout"}
        return {"status": "tests_passed" if result.returncode == 0 else "regression_or_test_failure", "patch_sha256": digest, "exit_code": result.returncode, "stdout": result.stdout[-5000:], "stderr": result.stderr[-5000:]}
