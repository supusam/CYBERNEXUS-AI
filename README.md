# CYBERNEXUS AI

**Defensive security analysis, remediation testing, and audit evidence.**

CYBERNEXUS AI is a self-hostable FastAPI beta combining source-code scanning, dependency vulnerability lookup, authorized baseline web scanning, AI-assisted patch drafting, isolated patch testing, and timestamped audit events.

## Implemented capabilities

| Capability | Status |
|---|---|
| FastAPI service and interactive API docs | Implemented |
| Semgrep multi-language source scanning | Implemented; Semgrep package/ruleset required |
| OSV package/version/ecosystem lookup | Implemented |
| OWASP ZAP baseline scan | Implemented; ZAP baseline script required |
| AI-assisted patch drafting | Implemented; requires an OpenAI-compatible API key |
| Patch application and Python regression tests in Docker | Implemented; requires patch runner image |
| Automated independent post-patch Semgrep/OSV/ZAP verification | Not yet orchestrated |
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

- Independent post-patch Semgrep re-scan and finding-to-finding verification are not yet wired into one automatic workflow.
- Dependency checks currently accept explicit package/version/ecosystem tuples; automatic parsing of every lockfile format is not included.
- Patch test image includes Python and pytest only. Projects requiring extra dependencies need a reviewed, prebuilt test image.
- Persistent job queues, multi-user roles, signed report exports, audit retention controls, and production security review remain future work.

## Responsible use

For defensive engineering and explicitly authorized testing only. Operators are responsible for obtaining permission, setting scope, and handling source code and findings securely.
