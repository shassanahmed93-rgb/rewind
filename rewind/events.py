"""Read three kinds of log into one simple event shape. Standard library only."""
from __future__ import annotations
import json, re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote_plus

CLF = re.compile(r'(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\d+|-)(?: "[^"]*" "([^"]*)")?')


@dataclass
class Event:
    ts: float
    source: str            # web | cloud | host
    ref: str               # file:line
    raw: str
    ip: str = ""
    action: str = ""
    d: dict = field(default_factory=dict)


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso_in(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def _web(line: str):
    m = CLF.match(line)
    if not m:
        return None
    ip, user, when, method, path, status, size, ua = m.groups()
    p, _, q = path.partition("?")
    return dict(ts=datetime.strptime(when, "%d/%b/%Y:%H:%M:%S %z").timestamp(), ip=ip, action=method,
                d=dict(path=unquote_plus(p), query=unquote_plus(q), status=int(status),
                       size=0 if size == "-" else int(size), ua=ua or "", user=user))


def _cloud(line: str):
    r = json.loads(line)
    u = r.get("userIdentity", {})
    ip = r.get("sourceIPAddress", "")
    return dict(ts=_iso_in(r["eventTime"]), ip="" if ip.endswith(".amazonaws.com") or ip == "AWS Internal" else ip, action=r["eventName"],
                d=dict(key=u.get("accessKeyId", ""), kind=u.get("type", ""), who=u.get("arn", ""),
                       req=r.get("requestParameters") or {}, res=r.get("responseElements") or {},
                       error=r.get("errorCode")))


def _host(line: str):
    r = json.loads(line)
    return dict(ts=_iso_in(r["ts"]), ip=r.get("src_ip", ""), action=r["event"], d=r)


FILES = {"web": ("access.log", _web), "cloud": ("cloudtrail.jsonl", _cloud), "host": ("host.jsonl", _host)}


def load(folder, sources=("web", "cloud", "host")):
    """Return (events sorted by time, number of lines that could not be read)."""
    out, bad = [], 0
    for s in sources:
        name, parse = FILES[s]
        path = Path(folder) / name
        if not path.exists():
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                line = line.rstrip("\r\n")
                if not line:
                    continue
                try:
                    got = parse(line)
                except (ValueError, KeyError, TypeError, AttributeError):
                    got = None
                if got is None:
                    bad += 1
                else:
                    raw = got["d"].pop("original", None) if s == "host" else None
                    out.append(Event(source=s, ref=f"{name}:{n}", raw=raw or line, **got))
    out.sort(key=lambda e: e.ts)
    return out, bad


def load_inventory(folder) -> dict:
    p = Path(folder) / "inventory.json"
    base = dict(trusted_ips=[], instances=[], app_roles={}, stored_keys={}, approved_accounts=[],
                bulk_readers=[], changes=[], sites={}, decoys={})
    if p.exists():
        base.update(json.loads(p.read_text(encoding="utf-8")))
    return base
