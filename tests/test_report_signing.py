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
