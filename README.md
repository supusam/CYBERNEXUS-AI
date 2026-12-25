# CYBERNEXUS AI

**Runtime status: RUNNING SUCCESSFULLY** — runtime status confirmed by the project owner.

**Defensive scan → identify → propose fix → test → independently verify → audit workflow.**

CYBERNEXUS AI is a self-hostable FastAPI platform for authorized security analysis and controlled remediation. Human approval is required before any deployment decision; this application does not deploy code.

## v1.0 security workflow

1. Semgrep scans the submitted source archive and records baseline findings.
2. OSV checks explicitly supplied package name, version, and ecosystem tuples.
3. An AI model proposes a minimal unified diff.
4. A disposable Docker runner applies the patch and runs the permitted Python pytest command with networking disabled.
5. A fresh Semgrep scan is combined with independent verification using Bandit (Python) and Trivy (when installed). Baseline and patched snapshots are compared. If no independent engine completes both passes, the result is `inconclusive` and approval is blocked.
6. The report stores source and patch hashes, timestamps, engine results, and maker/checker identities.
7. A separate authenticated approver must approve the workflow. The creator cannot approve their own workflow. Approval records a decision only; deployment remains external and manual.
8. Reports can be exported with an Ed25519 digital signature.

**Independent verification scope:** Bandit and Trivy are distinct engines from Semgrep. Bandit applies to Python files; Trivy is optional and must be installed separately. Semgrep plus at least one of Bandit or Trivy is required for a multi-engine pass. A verification `pass` means no new findings from the same independent engine(s) across baseline and patched workspaces; it does not prove the code is vulnerability-free. Existing findings remain visible in the report and require review.

## Authentication and maker/checker setup

Set these values in `.env` before using workflow endpoints:

- `AUTH_SECRET`: long, random secret used to authenticate short-lived bearer sessions.
- `BOOTSTRAP_ADMIN_USERNAME` and `BOOTSTRAP_ADMIN_PASSWORD`: first admin account; password must be at least 12 characters.
- `AUTH_TOKEN_TTL_SECONDS`: session lifetime (300–86400 seconds).

Login:

```http
POST /auth/login
Content-Type: application/json

{"username":"admin","password":"<bootstrap-password>"}
```

Use the returned `access_token` as `Authorization: Bearer <token>`.

An admin creates separate users with `POST /auth/users`:

```json
{"username":"security-maker","password":"<strong-password>","role":"maker"}
{"username":"security-checker","password":"<strong-password>","role":"approver"}
```

The maker runs `POST /workflow/run`. The checker (a different user ID) approves with `POST /workflow/{workflow_id}/approve` and body:

```json
{"decision":"APPROVE FOR DEPLOYMENT"}
```

Workflow report endpoints require authentication:
- `GET /workflow/{workflow_id}/report`
- `GET /workflow/{workflow_id}/report/signed`

## Signed audit reports

Install dependencies, then generate an Ed25519 key pair:

```bash
python scripts/generate_signing_key.py
```

Set `REPORT_SIGNING_PRIVATE_KEY_PATH=./data/keys/report-ed25519-private.pem`. The generated `data/keys` files are local secrets and must never be committed. Keep the private key in a secrets manager or protected host volume in production. Pin the public key independently; do not trust a public key merely because it is embedded in an exported envelope.

The signed endpoint first validates the complete append-only audit hash chain, then returns the canonical report, full audit chain, SHA-256 digest, Ed25519 signature, and public key. If the audit log is malformed or tampered with, signing is refused. The public key embedded in the envelope is informational; verify with the separately pinned trusted public key. Verify it with the pinned public key:

```bash
python scripts/verify_signed_report.py signed-report.json --public-key data/keys/report-ed25519-public.pem
```

## Quick start

Requirements: Python 3.12+, Docker for patch testing, Semgrep, and an internet connection for rule packs and OSV.

```bash
git clone https://github.com/supusam/CYBERNEXUS-AI.git
cd CYBERNEXUS-AI
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload
```

Build the disposable patch runner:

```bash
docker build -f Dockerfile.patch -t cybernexus-patch-runner:latest .
```

Install Trivy separately to enable the second independent engine for non-Python and dependency/configuration findings. Bandit is installed through `requirements.txt`.

## API overview

- `GET /health`
- `POST /auth/login`, `POST /auth/users`
- `POST /workflow/run`
- `GET /workflow/{workflow_id}/report`
- `GET /workflow/{workflow_id}/report/signed`
- `POST /workflow/{workflow_id}/approve`
- `POST /scan/source`, `POST /scan/dependencies`, `POST /scan/zap`
- `POST /patch/draft`, `POST /patch/test`
- `POST /verify/source` (requires Semgrep baseline findings and `baseline_independent_engines` snapshots; Semgrep-only requests are explicitly inconclusive)
- `GET /audit/events`

## Safety boundaries and limitations

- ZAP baseline scans are restricted to configured authorized hostnames; active scanning is not exposed.
- Source archives are treated as untrusted input and path traversal is rejected.
- Patch testing uses a disposable Docker environment with networking disabled and constrained privileges.
- AI output is an untrusted proposal, never proof of remediation.
- Maker/checker approval is an application-level control. Protect `AUTH_SECRET`, bootstrap credentials, database files, signing keys, and the host.
- Ed25519 report signatures establish integrity and signer-key possession. They do not establish that scanner findings are complete or that remediation is safe.
- This is a security engineering beta, not a certified or production-hardened product. Perform independent penetration testing, secrets management, backup/retention design, and deployment hardening before production use.

## Tests

```bash
python -m compileall -q app tests scripts
pytest -q
```

For defensive engineering and explicitly authorized testing only.
