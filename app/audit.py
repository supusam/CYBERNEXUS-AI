import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from uuid import uuid4

_lock = Lock()

def record_event(event_type: str, payload: dict, audit_dir: str) -> dict:
    directory = Path(audit_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "events.jsonl"
    with _lock:
        previous = ""
        if path.exists():
            with path.open("rb") as stream:
                for line in stream:
                    try:
                        previous = json.loads(line).get("record_hash", previous)
                    except json.JSONDecodeError:
                        continue
        record = {
            "event_id": str(uuid4()),
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "payload": payload,
            "previous_hash": previous,
        }
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
        record["record_hash"] = hashlib.sha256(canonical).hexdigest()
        with path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, sort_keys=True) + "\n")
        return record


def verify_audit_chain(records: list[dict]) -> dict:
    """Verify every record hash and previous-hash link in chronological order."""
    previous = ""
    for index, record in enumerate(records):
        supplied_hash = record.get("record_hash")
        payload = {key: value for key, value in record.items() if key != "record_hash"}
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        calculated = hashlib.sha256(canonical).hexdigest()
        if record.get("previous_hash", "") != previous:
            return {"valid": False, "checked_records": index, "failed_index": index, "reason": "previous_hash mismatch"}
        if supplied_hash != calculated:
            return {"valid": False, "checked_records": index, "failed_index": index, "reason": "record_hash mismatch"}
        previous = supplied_hash
    return {"valid": True, "checked_records": len(records), "final_hash": previous}
