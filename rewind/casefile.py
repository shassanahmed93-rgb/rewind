"""Write a case as a hash-chained file, and check that nobody changed it since."""
from __future__ import annotations
import hashlib, json
from pathlib import Path

START = "0" * 64


def _hash(prev, body):
    return hashlib.sha256((prev + json.dumps(body, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()


def write(path, records) -> str:
    prev, lines = START, []
    for n, body in enumerate(records):
        body = dict(body, n=n)
        h = _hash(prev, body)
        lines.append(json.dumps(dict(body=body, prev=prev, hash=h), sort_keys=True))
        prev = h
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return prev


def verify(path, head=None):
    """Return (ok, message). Without a saved head hash, a cut-off or fully rewritten file can't be spotted."""
    prev = START
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    if not lines:
        return False, "The file is empty"
    for n, line in enumerate(lines):
        try:
            r = json.loads(line)
            good = r["prev"] == prev and r["body"]["n"] == n and r["hash"] == _hash(prev, r["body"])
        except (ValueError, KeyError, TypeError):
            good = False
        if not good:
            return False, f"Record {n} was changed, removed or damaged"
        prev = r["hash"]
    if head and head != prev:
        return False, "The chain is whole, but its end does not match the hash you saved"
    return True, f"{len(lines)} records intact. End hash {prev}"


def file_hash(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
