# CYBERNEXUS AI

**Defensive security analysis, remediation testing, human approval gates, and audit evidence.**

CYBERNEXUS AI v1.0 is a self-hostable FastAPI platform combining source-code scanning, dependency vulnerability lookup, authorized baseline web scanning, AI-assisted patch drafting, isolated patch testing, fresh post-patch verification, human approval recording, and timestamped audit events.

## v1.0 unified workflow\n\nThe new workflow endpoint coordinates the remediation lifecycle in one run:\n\n1. Scan the uploaded source archive with Semgrep and capture the baseline findings.\n2. Query OSV for each explicitly supplied package name, exact version, and ecosystem.\n3. Select a finding and ask the configured AI model for a minimal unified diff.\n4. Apply the proposed diff and run the allowed Python pytest command in the isolated Docker patch runner.\n5. Re-apply the diff in a separate temporary workspace and perform a fresh Semgrep scan; compare baseline and fresh findings.\n6. Persist a JSON report and hash-chained audit events with UTC timestamps and source/patch SHA-256 digests.\n7. If tests pass and verification reports no unresolved or new findings, a named human approver can record approval using the exact decision phrase. This records approval only; this API does not deploy code.\n\n### Unified workflow API\n\n- `POST /workflow/run` — multipart fields: `source_zip` (ZIP), `finding_index` (zero-based, default `0`), and `dependencies_json` (JSON array, default `[]`), and optional `zap_target` (authorized HTTP(S) URL restricted by `ZAP_ALLOWED_HOSTS`). Requires Semgrep, Docker patch runner, and an OpenAI-compatible API key for the complete path.\n- `GET /workflow/{workflow_id}/report` — retrieve the persisted workflow report.\n- `POST /workflow/{workflow_id}/approve` — JSON body `{"approver":"Reviewer name","decision":"APPROVE FOR DEPLOYMENT"}`. Approval is blocked unless regression tests pass and the fresh verification verdict is `fixed`. Approval never triggers deployment.\n\n**Verification terminology:** v1.0 performs a fresh post-patch Semgrep run in a separate workspace. It is a fresh verification pass, but not a different independent scanning engine (`independent_engine: false`). Do not treat it as proof that all vulnerabilities are absent.\n\n## Implemented capabilities

| Capability | Status |
|---|---|
| FastAPI service and interactive API docs | Implemented |
| Semgrep multi-language source scanning | Implemented; Semgrep package/ruleset required |
| OSV package/version/ecosystem lookup | Implemented |
| OWASP ZAP baseline scan | Implemented; ZAP baseline script required |
| AI-assisted patch drafting | Implemented; requires an OpenAI-compatible API key |
| Patch application and Python regression tests in Docker | Implemented; requires patch runner image |
| Unified scan-to-approval workflow | Implemented; see verification limitation below |
| UTC timestamped hash-chained audit events | Implemented |
| Production deployment hardening | Requires operator configuration and review |

This is a functional beta, not a certified or production-hardened security product.

## Quick start

Requirements: Python 3.12+, Docker (for patch testing), and an internet connection for Semgrep rule packs and OSV lookups.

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

Open http://127.0.0.1:8000/docs.

For DAST, install OWASP ZAP and ensure `zap-baseline.py` is on PATH. Configure `ZAP_ALLOWED_HOSTS` with exact authorized hostnames.

Build the isolated patch-test image:

```bash
docker build -f Dockerfile.patch -t cybernexus-patch-runner:latest .
```

## API

- `GET /health` — service health.
- `POST /scan/source` — multipart ZIP source archive; runs Semgrep.
- `POST /scan/dependencies` — JSON list of package name, exact version, and OSV ecosystem.
- `POST /scan/zap` — ZAP baseline scan of an allowlisted HTTP(S) target.
- `POST /patch/draft` — AI proposes a unified diff; it is not automatically applied.
- `POST /patch/test` — source ZIP + unified diff + Python pytest command; applies and tests the patch in disposable Docker containers with networking disabled.
- `POST /verify/source` — fresh Semgrep run compared with supplied baseline findings; reports fixed, unresolved, and new findings.
- `GET /audit/events` — recent audit records.

If `API_TOKEN` is configured, protected endpoints require the `X-API-Key` header.

Example dependency request:

```json
{
  "dependencies": [
    {"name": "requests", "version": "2.31.0", "ecosystem": "PyPI"},
    {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"}
  ]
}
```

## Configuration

Copy `.env.example` to `.env`. Set a long random `API_TOKEN` before exposing the API. Set `OPENAI_API_KEY` to enable patch drafting. Configure `ZAP_ALLOWED_HOSTS` to exact hostnames you are authorized to test.

Never commit `.env`, credentials, source archives, or customer data.

## Safety boundaries

- Only scan targets explicitly listed in `ZAP_ALLOWED_HOSTS`.
- Target URLs must use HTTP or HTTPS and resolve to globally routable or loopback addresses. Keep the allowlist narrow; do not put third-party systems in it without written authorization.
- ZAP baseline mode is used; active scanning is not exposed by this beta.
- Patch tests run with Docker networking disabled, read-only container root, dropped capabilities, no-new-privileges, process/memory/CPU limits, and a disposable workspace.
- Only Python pytest commands are enabled by the patch test API.
- Proposed patches require human review. The service does not deploy code or modify production.
- AI output is a suggestion, not proof of remediation.

## Run tests

```bash
pytest -q
```

The included tests cover basic validation. Integration tests require Semgrep, Docker, ZAP, and external OSV/API connectivity. CI runs the unit tests and Python compilation checks.

## Known limitations / next release gates

- The v1.0 verification stage re-runs Semgrep in a separate workspace, but it uses the same scanner engine and ruleset rather than a distinct independent engine. Multi-engine verification remains a release gate.
- Dependency checks currently accept explicit package/version/ecosystem tuples; automatic parsing of every lockfile format is not included.
- Patch test image includes Python and pytest only. Projects requiring extra dependencies need a reviewed, prebuilt test image.
- Persistent job queues, multi-user roles, signed report exports, audit retention controls, a deployment adapter, and production security review remain future work.

## Responsible use

For defensive engineering and explicitly authorized testing only. Operators are responsible for obtaining permission, setting scope, and handling source code and findings securely.
