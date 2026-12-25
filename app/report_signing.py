"""Ed25519 detached signatures for canonical workflow report JSON."""
import base64, hashlib, json
from datetime import datetime, timezone
from pathlib import Path
from fastapi import HTTPException
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .config import get_settings

def canonical_report(report: dict) -> bytes:
    return json.dumps(report,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")

def signed_envelope(report: dict) -> dict:
    path=get_settings().report_signing_private_key_path
    if not path or not Path(path).is_file():
        raise HTTPException(503,"Report signing key is not configured. Generate an Ed25519 key and set REPORT_SIGNING_PRIVATE_KEY_PATH.")
    try:
        key=serialization.load_pem_private_key(Path(path).read_bytes(),password=None)
        if not isinstance(key,Ed25519PrivateKey):
            raise ValueError("Signing key must be Ed25519")
        raw=canonical_report(report)
        signature=key.sign(raw)
        public=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        return {"signature_algorithm":"Ed25519","signed_at_utc":datetime.now(timezone.utc).isoformat(),
                "report_sha256":hashlib.sha256(raw).hexdigest(),
                "signature_base64":base64.b64encode(signature).decode(),
                "public_key_pem":public,"report":report}
    except Exception as exc:
        raise HTTPException(500,"Could not sign report with configured Ed25519 key") from exc
