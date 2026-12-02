import argparse
import json
import os
from pathlib import Path

import django

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "settings")
django.setup()

from vault.security import verified_events

parser = argparse.ArgumentParser(description="Verify the audit log and optionally save a trusted checkpoint.")
parser.add_argument("checkpoint", type=Path, help="Path in a separately protected location")
parser.add_argument("--update", action="store_true", help="Save the head after successful verification")
args = parser.parse_args()

try:
    checkpoint = None
    if args.checkpoint.exists():
        saved = json.loads(args.checkpoint.read_text(encoding="utf-8"))
        checkpoint = (saved["sequence"], saved["tag"])
    elif not args.update:
        parser.error("Checkpoint missing. Initialize it from a trusted log with --update.")
    events = verified_events(checkpoint)
    if args.update and events:
        latest = events[-1]
        output = json.dumps({"sequence": latest["sequence"], "tag": latest["tag"]})
        temporary = args.checkpoint.with_name(args.checkpoint.name + ".tmp")
        temporary.write_text(output, encoding="utf-8")
        temporary.replace(args.checkpoint)
except (KeyError, OSError, ValueError) as error:
    parser.exit(1, f"Verification failed: {error}\n")
print(f"Verified {len(events)} audit entries.")
