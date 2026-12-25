import argparse, base64, hashlib, json
from pathlib import Path
from cryptography.hazmat.primitives import serialization

parser=argparse.ArgumentParser(description="Verify a CYBERNEXUS Ed25519 signed report")
parser.add_argument("envelope")
parser.add_argument("--public-key",required=True,help="Trusted, independently pinned Ed25519 public key PEM")
args=parser.parse_args()
envelope=json.loads(Path(args.envelope).read_text(encoding="utf-8"))
report=envelope["report"]
canonical=json.dumps(report,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")
digest=hashlib.sha256(canonical).hexdigest()
if digest != envelope["report_sha256"]:
    raise SystemExit("INVALID: report SHA-256 does not match envelope")
key=serialization.load_pem_public_key(Path(args.public_key).read_bytes())
key.verify(base64.b64decode(envelope["signature_base64"]),canonical)
print("VALID: Ed25519 signature and report digest verified")
print("workflow_id:",report.get("workflow_id"))
print("signed_at_utc (informational):",envelope.get("signed_at_utc"))
