"""Turn log files as people really have them into the three files Rewind reads."""
from __future__ import annotations
import gzip, io, json, re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from .events import CLF, FILES

SSH = re.compile(r"^(?:(\w{3}\s+\d+ \d\d:\d\d:\d\d)|(\d{4}-\d\d-\d\dT\S+)) (\S+) sshd\S*: (Failed|Accepted) (\S+) for (?:invalid user )?(\S+) from (\S+)")
MAX_UNZIPPED = 400_000_000


class BadLog(ValueError):
    pass


def _text(data: bytes) -> str:
    if data[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as z:
                data = z.read(MAX_UNZIPPED + 1)
        except (OSError, EOFError) as e:
            raise BadLog("This .gz file is damaged") from e
        if len(data) > MAX_UNZIPPED:
            raise BadLog("This file is too big once unzipped")
    return data.decode("utf-8-sig", errors="replace")


def _ssh(m, now):
    old, new, host, word, method, user, ip = m.groups()
    if new:
        ts = datetime.fromisoformat(new.replace("Z", "+00:00"))
        ts = ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    else:                                   # old syslog lines carry no year: pick the latest one not in the future
        ts = datetime.strptime(f"{now.year} {' '.join(old.split())}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        if ts > now + timedelta(days=1):
            ts = ts.replace(year=now.year - 1)
    return dict(ts=ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), host=host, src_ip=ip, user=user,
                event="login_ok" if word == "Accepted" else "login_failed", method=method, original=m.string)


def sort_file(name: str, data: bytes, now=None):
    """Return (kind, lines). Kind is web, cloud, host or inventory."""
    now = now or datetime.now(timezone.utc)
    text = _text(data).strip()
    if not text:
        raise BadLog(f"{name} is empty")
    if text[0] == "{":
        try:
            whole = json.loads(text)
        except ValueError:
            whole = None
        if isinstance(whole, dict) and isinstance(whole.get("Records"), list):
            return "cloud", [json.dumps(r) for r in whole["Records"]]
        if isinstance(whole, dict) and {"trusted_ips", "instances", "decoys"} & set(whole):
            return "inventory", [json.dumps(whole)]
    lines = text.splitlines()
    for line in lines[:200]:
        if CLF.match(line):
            return "web", lines
        if line.startswith("{"):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if "eventName" in r:
                return "cloud", lines
            if "event" in r and "ts" in r:
                return "host", lines
    logins = [m for m in map(SSH.match, lines) if m]
    if logins:
        return "host", [json.dumps(_ssh(m, now)) for m in logins]
    raise BadLog(f"{name} is not a log Rewind can read")


def prepare(files, folder, trusted=()):
    """Write the sorted logs to `folder`. Returns how many lines of each kind were found."""
    got, inv = {"web": [], "cloud": [], "host": []}, {}
    for name, data in files:
        kind, lines = sort_file(name, data)
        if kind == "inventory":
            inv = json.loads(lines[0])
        else:
            got[kind] += lines
    if not any(got.values()):
        raise BadLog("Add at least one log file")
    for kind, lines in got.items():
        if lines:
            (Path(folder) / FILES[kind][0]).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    inv["trusted_ips"] = sorted(set(inv.get("trusted_ips", [])) | set(trusted))
    (Path(folder) / "inventory.json").write_text(json.dumps(inv), encoding="utf-8")
    return {k: len(v) for k, v in got.items()}
