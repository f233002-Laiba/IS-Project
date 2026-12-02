import os
import secrets
from pathlib import Path

key_dir = Path(os.environ.get("SDMS_KEYS", Path(__file__).parent / "local-keys"))
key_dir.mkdir(mode=0o700, exist_ok=True, parents=True)
for name in ("django.key", "document-1.key", "audit.key"):
    try:
        with open(key_dir / name, "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as target:
            target.write(secrets.token_hex(32))
    except FileExistsError:
        print(f"Kept {name}")
    else:
        print(f"Created {name}")
