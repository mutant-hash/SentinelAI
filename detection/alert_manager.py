import hashlib
from datetime import datetime, timezone
import uuid

def generate_fingerprint(
    source_ip,
    threat_type,
    username=None,
    event_window=None
):

    fingerprint_data = (
        f"{source_ip}|{threat_type}|{username}|{event_window}"
    )

    fingerprint = hashlib.sha256(
        fingerprint_data.encode("utf-8")
    ).hexdigest()

    return fingerprint

def create_alert(
    source_ip,
    threat_type,
    severity,
    details,
    username=None,
    event_window=None
):

    fingerprint = generate_fingerprint(
        source_ip=source_ip,
        threat_type=threat_type,
        username=username,
        event_window=event_window
    )

    alert = {
        "alert_id": str(uuid.uuid4())[:8].upper(),
        "fingerprint": fingerprint,
        "detected_at": datetime.now(timezone.utc).isoformat(),
        "source_ip": source_ip,
        "username": username,
        "threat_type": threat_type,
        "severity": severity,
        "details": details
    }

    return alert