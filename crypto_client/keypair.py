"""Loads this user's private El Gamal key from the gitignored keypair.txt
(the same file the pre-installed-CA-information email asked each student to
generate -- see Requirements_v1.md)."""
from pathlib import Path


def load_private_key(path) -> int:
    for line in Path(path).read_text().splitlines():
        if line.startswith("PRIVATE KEY"):
            return int(line.split(":", 1)[1].strip())
    raise ValueError("no 'PRIVATE KEY' line found in keypair file")
