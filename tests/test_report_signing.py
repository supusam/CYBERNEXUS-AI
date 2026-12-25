import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from app.report_signing import canonical_report

def test_canonical_report_is_deterministic():
    assert canonical_report({"b":2,"a":1})==canonical_report({"a":1,"b":2})

def test_ed25519_sign_and_verify():
    key=Ed25519PrivateKey.generate()
    data=canonical_report({"workflow_id":"demo","status":"verified"})
    signature=key.sign(data)
    key.public_key().verify(signature,data)

from types import SimpleNamespace
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from app import report_signing
import base64, hashlib

def test_signed_envelope_is_verifiable_with_trusted_public_key(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    private_path = tmp_path / "signing.pem"
    private_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    monkeypatch.setattr(report_signing, "get_settings", lambda: SimpleNamespace(
        report_signing_private_key_path=str(private_path)
    ))
    report = {"workflow_id":"test-workflow","status":"human_approved_not_deployed"}
    envelope = report_signing.signed_envelope(report)
    canonical = report_signing.canonical_report(report)
    assert envelope["report_sha256"] == hashlib.sha256(canonical).hexdigest()
    key.public_key().verify(base64.b64decode(envelope["signature_base64"]), canonical)
