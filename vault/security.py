import hashlib
import hmac
import json
import os
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timezone

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings

MAX_FILE = 5 * 1024 * 1024


def key(name):
    return bytes.fromhex((settings.KEY_DIR / name).read_text().strip())


def blob_path(storage_id):
    return settings.DATA_DIR / "blobs" / str(storage_id)


def write_blob(document_id, upload):
    storage_id = uuid.uuid4()
    path = blob_path(storage_id)
    path.parent.mkdir(exist_ok=True)
    nonce = os.urandom(12)
    associated_data = document_id.bytes + storage_id.bytes
    payload = AESGCM(key("document-1.key")).encrypt(nonce, upload.read(), associated_data)
    with path.open("xb") as target:
        target.write(nonce + payload)
    return storage_id


def read_blob(document):
    payload = blob_path(document.storage_id).read_bytes()
    associated_data = document.id.bytes
    if document.binds_storage_id:
        associated_data += document.storage_id.bytes
    return AESGCM(key(f"document-{document.key_version}.key")).decrypt(
        payload[:12], payload[12:], associated_data,
    )


def audit_connection():
    connection = sqlite3.connect(settings.DATA_DIR / "audit.sqlite3", timeout=10)
    connection.execute("""
        CREATE TABLE IF NOT EXISTS events (
            sequence INTEGER PRIMARY KEY, payload TEXT NOT NULL, tag TEXT NOT NULL
        )
    """)
    return connection


def event_tag(sequence, payload, previous):
    message = f"{sequence}:{previous}:{payload}".encode()
    return hmac.new(key("audit.key"), message, hashlib.sha256).hexdigest()


def audit(action, actor=None, document=None, outcome="success", recipient=None, *, username=None, source_ip=None):
    payload = json.dumps({
        "utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "actor": actor, "action": action, "document": str(document) if document else None,
        "outcome": outcome, "recipient": recipient,
        "username": username, "source_ip": source_ip,
    }, sort_keys=True, separators=(",", ":"))
    with closing(audit_connection()) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        last = connection.execute("SELECT sequence, tag FROM events ORDER BY sequence DESC LIMIT 1").fetchone()
        sequence, previous = last or (0, "")
        tag = event_tag(sequence + 1, payload, previous)
        connection.execute("INSERT INTO events VALUES (?, ?, ?)", (sequence + 1, payload, tag))


def verified_events(checkpoint=None):
    with closing(audit_connection()) as connection:
        rows = connection.execute("SELECT sequence, payload, tag FROM events ORDER BY sequence").fetchall()
    previous = ""
    events = []
    checkpoint_found = checkpoint is None
    for expected, (sequence, payload, tag) in enumerate(rows, start=1):
        if expected != sequence or not hmac.compare_digest(tag, event_tag(sequence, payload, previous)):
            raise ValueError(f"Audit verification failed at entry {expected}.")
        if checkpoint == (sequence, tag):
            checkpoint_found = True
        events.append({"sequence": sequence, "tag": tag, **json.loads(payload)})
        previous = tag
    if not checkpoint_found:
        raise ValueError("The protected audit checkpoint is missing or does not match.")
    return events
