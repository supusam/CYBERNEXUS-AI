from app.audit import record_event, verify_audit_chain

def test_audit_chain_verifies_and_detects_tampering(tmp_path):
    first = record_event("scan", {"scan_id":"one"}, str(tmp_path))
    second = record_event("approval", {"scan_id":"one"}, str(tmp_path))
    assert verify_audit_chain([first, second])["valid"] is True
    tampered = [first, {**second, "payload":{"scan_id":"changed"}}]
    result = verify_audit_chain(tampered)
    assert result["valid"] is False
    assert result["failed_index"] == 1
