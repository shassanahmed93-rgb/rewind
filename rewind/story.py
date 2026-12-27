"""Join steps into attack stories, and work out what each step depended on."""
from __future__ import annotations
from .detect import Step

RAISE_AT = 3          # total weight needed before a story becomes an alert
MAX_GAP = 14 * 86400   # for a shared address or server. A shared key links steps at any distance
ON_HOST = {"spray", "login", "cred_file", "shell", "cron", "exfil", "webshell"}


def _linked(a: Step, b: Step) -> bool:
    if a.uses and a.uses == b.uses or set(a.gains) & {b.uses} or set(b.gains) & {a.uses}:
        return True
    if b.ts - a.end > MAX_GAP:
        return False
    if a.ip and a.ip == b.ip:
        return True
    return bool(a.host and a.host == b.host and a.kind in ON_HOST and b.kind in ON_HOST)


def assign_server_keys(steps, inv):
    """Link a server-key theft to the key that later turned up outside.

    The web log never shows the key itself, so this is an inference: same server role,
    first outside use after the theft. The case file says so.
    """
    roles = {i["id"]: i for i in inv["instances"]}
    for s in steps:
        if s.kind != "ssrf" or not s.facts.get("got_keys"):
            continue
        for t in steps:
            inst = roles.get(t.facts.get("who", "").rsplit("/", 1)[-1])
            if t.kind == "role_key_outside" and inst and inst["host"] == s.host and 0 <= t.ts - s.ts < 6 * 3600:
                s.gains.append(t.uses)
                s.facts["inferred_link"] = True


def build(steps, inv):
    assign_server_keys(steps, inv)
    live = [s for s in steps if not s.explained]
    groups = []
    for s in live:
        hit = [g for g in groups if any(_linked(x, s) for x in g)]
        merged = [x for g in hit for x in g] + [s]
        groups = [g for g in groups if g not in hit] + [merged]
    stories, watch = [], []
    for g in groups:
        g.sort(key=lambda s: (s.ts, s.end))
        (stories if sum(s.weight for s in g) >= RAISE_AT else watch).append(g)
    stories.sort(key=lambda g: g[0].ts)
    return stories, watch


NEEDS_KIND = {"login": ["spray"], "cred_file": ["login", "shell"], "shell": ["webshell"],
              "cron": ["shell", "login"], "exfil": ["shell", "login"]}


def dependencies(story):
    """For each step, the index of the earlier step it could not have happened without."""
    deps = []
    for i, s in enumerate(story):
        dep = None
        for j in range(i - 1, -1, -1):
            p = story[j]
            if s.uses and s.uses in p.gains:
                dep = j
                break
            if p.kind in NEEDS_KIND.get(s.kind, []) and (p.host == s.host):
                dep = j
                break
        deps.append(dep)
    return deps
