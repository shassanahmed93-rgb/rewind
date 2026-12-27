"""Replay a story with controls switched on, and show where it stops.

A control gets credit only for a step whose recorded facts match its rule. Nothing gets
credit by default. This is a model of the recorded attack, not proof about future ones.
"""
from __future__ import annotations
from itertools import combinations
from .story import dependencies

CONTROLS = [
    dict(id="imdsv2", name="Protect server cloud keys", detail="Require IMDSv2 on every server",
         nist="AC-3, CM-6", soc2="CC6.1", why="The key address stops answering the simple request the attacker used."),
    dict(id="least", name="Give the app only what it needs", detail="Least-privilege role for the web app",
         nist="AC-6", soc2="CC6.3", why="The web app's role has no permission to do this."),
    dict(id="mfa", name="Second sign-in step", detail="MFA on remote logins",
         nist="IA-2(1), IA-2(2)", soc2="CC6.1", why="The guessed password alone no longer logs in."),
    dict(id="nokeys", name="No permanent keys on servers", detail="Short-lived credentials only",
         nist="IA-5", soc2="CC6.1", why="There is no permanent key on the disk to read."),
    dict(id="upload", name="Uploads can't run", detail="Block code from running in the upload folder",
         nist="CM-7", soc2="CC6.8", why="The uploaded file is stored but never runs."),
    dict(id="guard", name="Account-wide guardrails", detail="Nobody can stop logging or share disks outside",
         nist="AU-9, AC-3", soc2="CC6.1", why="The account refuses this action, even for an admin."),
    dict(id="alert", name="Alert on new admins", detail="Someone responds and locks the attacker out",
         nist="SI-4, IR-4", soc2="CC7.2, CC7.4", why="The team was alerted and locked the attacker out."),
    dict(id="traps", name="Plant fake keys and files", detail="Someone responds when a trap is touched",
         nist="SC-26, IR-4", soc2="CC7.2, CC7.4", why="A trap was touched, so the team locked the attacker out."),
    dict(id="keep", name="Keep logs for a year", detail="Longer log retention",
         nist="AU-11", soc2="CC7.2", why=""),
]
IDS = [c["id"] for c in CONTROLS]
WAKES = {"alert": {"new_admin"}, "traps": {"trap", "trap_file"}}   # which steps set off which alarm
RESPONSE_MINUTES = [5, 15, 30, 60]


def blocks(cid: str, s, inv) -> bool:
    if cid == "imdsv2":
        return s.kind == "ssrf" and bool(s.facts.get("plain_get"))
    if cid == "least":
        allowed = inv["app_roles"].get(s.facts.get("role", ""))
        if allowed is None or s.kind in ("role_key_outside",):
            return False
        return any(e.action not in allowed or
                   e.action == "GetObject" and e.d["req"].get("bucketName") not in allowed["GetObject"]
                   for e in s.events)
    if cid == "mfa":
        return s.kind == "login" and s.facts.get("method") == "password"
    if cid == "nokeys":
        return s.kind == "cred_file" and any(k.startswith("AKIA") for k in s.gains)
    if cid == "upload":
        return s.kind == "webshell"
    if cid == "guard":
        return s.kind in ("stop_logging", "share_snapshot")
    return False                       # 'alert' and 'traps' work by time, 'keep' stops nothing


def replay(story, on, inv, minutes=15, deps=None):
    """Return one result per step: status is ran | blocked | lost | cut | contained."""
    deps = deps if deps is not None else dependencies(story)
    out, contain, woke = [], None, None
    for i, s in enumerate(story):
        d = deps[i]
        if d is not None and out[d]["status"] not in ("ran", "cut"):
            r = dict(status="lost", by=d)
        elif contain and s.ts >= contain:
            r = dict(status="contained", by=woke)
        else:
            c = next((c for c in IDS if c in on and blocks(c, s, inv)), None)
            if c:
                r = dict(status="blocked", by=c)
            elif contain and s.end > contain:
                r = dict(status="cut", by=woke)
            else:
                r = dict(status="ran", by=None)
        out.append(r)
        for c, kinds in WAKES.items():
            # A trap goes off at the first touch. A new admin is only clear once the rights are granted.
            due = (s.ts if c == "traps" else s.end) + minutes * 60
            if c in on and s.kind in kinds and r["status"] == "ran" and (contain is None or due < contain):
                contain, woke = due, c
    return out


CODE = {"ran": ".", "lost": "x", "contained": "!", "cut": "~"}


def encode(results):
    return "".join(CODE.get(r["status"]) or str(IDS.index(r["by"])) for r in results)


def all_replays(story, inv):
    """Every combination of controls, so the dashboard shows answers and never recomputes them."""
    deps = dependencies(story)
    return {str(m): [encode(replay(story, {c for b, c in enumerate(IDS) if mask >> b & 1}, inv, m, deps))
                     for mask in range(2 ** len(IDS))] for m in RESPONSE_MINUTES}


HARM = {"bulk_read", "share_snapshot", "exfil", "sqli", "enum"}


def goals(story):
    """The steps worth stopping: the harmful ones, or the last step if no harm was seen yet."""
    return [i for i, s in enumerate(story) if s.kind in HARM] or [len(story) - 1]


def score(story, inv, minutes=15):
    """For each control alone: steps prevented, first step stopped, and whether the harm still happened."""
    rows = []
    for c in CONTROLS:
        r = replay(story, {c["id"]}, inv, minutes)
        stopped = [i for i, x in enumerate(r) if x["status"] in ("blocked", "lost", "contained")]
        rows.append(dict(id=c["id"], stopped=len(stopped), first=stopped[0] if stopped else None,
                         harm_stopped=all(r[i]["status"] in ("blocked", "lost", "contained")
                                          for i, s in enumerate(story) if s.kind in HARM)
                         and any(s.kind in HARM for s in story)))
    return rows


def smallest_fix(story, inv, minutes=15):
    """Smallest sets of controls that stop every step worth stopping."""
    harm = goals(story)
    for n in range(1, len(IDS) + 1):
        good = [list(c) for c in combinations(IDS, n) if
                all(replay(story, set(c), inv, minutes)[i]["status"] in ("blocked", "lost", "contained") for i in harm)]
        if good:
            return good
    return []
