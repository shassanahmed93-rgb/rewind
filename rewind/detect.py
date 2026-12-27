"""Turn events into attack steps. Every step keeps its evidence and both sides of the argument.

Speed limits only apply to activity by accounts we have no reason to doubt. Once a key, a new
user or a server is known to be in the attacker's hands, everything it does counts, however slow.

Plain rules, no model. Thresholds are at the top so they can be read and challenged.
"""
from __future__ import annotations
import re
from collections import defaultdict
from dataclasses import dataclass, field
from urllib.parse import unquote_plus
from .events import Event, iso

T = dict(recon_calls=5, recon_window=900, bulk_objects=60, bulk_window=3600, spray_fails=8, spray_users=3,
         spray_window=1800, probe_requests=40, probe_window=60, enum_ids=30, exfil_bytes=20_000_000,
         slow_spray_window=7 * 86400, slow_spray_ips=3, slow_probe_misses=30,
         own_days=3, look_back=3 * 86400, trap_back=86400)

KINDS = {  # kind: (title, ATT&CK id, weight, plain description)
    "ssrf": ("Server tricked into giving up its cloud keys", "T1552.005", 3),
    "role_key_outside": ("Server's cloud keys used from outside", "T1078.004", 3),
    "user_key_outside": ("Stored cloud key used from a new place", "T1078.004", 1),
    "recon": ("Looking around the cloud account", "T1580", 1),
    "new_admin": ("New admin user created", "T1136.003", 2),
    "bulk_read": ("Files copied from cloud storage", "T1530", 2),
    "stop_logging": ("Cloud logging switched off", "T1685.002", 3),
    "share_snapshot": ("Disk copy shared with an outside account", "T1537", 3),
    "trap": ("Fake key used", "T1078.004", 3),
    "trap_file": ("Fake file opened", "T1530", 3),
    "spray": ("Passwords guessed across many users", "T1110.003", 1),
    "login": ("Guessed password worked", "T1078", 3),
    "cred_file": ("Cloud key read from the server's disk", "T1552.001", 3),
    "probe": ("Site probed for weak spots", "T1595.003", 1),
    "webshell": ("Uploaded file runs as code", "T1505.003", 3),
    "shell": ("Web server started a command shell", "T1059.004", 3),
    "cron": ("Scheduled job added to stay in", "T1053.003", 2),
    "exfil": ("Data sent out of the server", "T1041", 3),
    "sqli": ("Database read through a web form", "T1190", 3),
    "enum": ("One client walked through other people's records", "T1190", 3),
}


@dataclass
class Step:
    kind: str
    ts: float
    end: float
    source: str
    events: list
    ip: str = ""
    uses: str = ""                       # identity this step acts as
    gains: list = field(default_factory=list)  # identities this step hands the attacker
    host: str = ""
    facts: dict = field(default_factory=dict)
    pro: list = field(default_factory=list)    # reasons this is an attack
    con: list = field(default_factory=list)    # innocent explanations that hold
    explained: bool = False

    title = property(lambda s: KINDS[s.kind][0])
    technique = property(lambda s: KINDS[s.kind][1])
    weight = property(lambda s: s.facts.get("weight", KINDS[s.kind][2]))


def _step(kind, evs, **k) -> Step:
    return Step(kind, evs[0].ts, evs[-1].ts, evs[0].source, evs, **k)


def _windows(evs, seconds):
    """Split sorted events wherever the gap is longer than `seconds`."""
    run = []
    for e in evs:
        if run and e.ts - run[-1].ts > seconds:
            yield run
            run = []
        run.append(e)
    if run:
        yield run


def _densest(evs, seconds):
    best, lo = (0, 0), 0
    for hi in range(len(evs)):
        while evs[hi].ts - evs[lo].ts > seconds:
            lo += 1
        if hi + 1 - lo > best[1] - best[0]:
            best = (lo, hi + 1)
    return evs[best[0]:best[1]]


SQLI = re.compile(r"union\s+(all\s+)?select|'\s*or\s+['\d]|sqlite_master|information_schema|;\s*(select|drop)\s", re.I)
META = re.compile(r"169\.254\.169\.254|\[?fd00:ec2::254", re.I)
SHELL_EXT = re.compile(r"\.(php\d?|phtml|jspx?|aspx?)$", re.I)
SCANNER = re.compile(r"sqlmap|nikto|nuclei|dirbuster|gobuster|masscan", re.I)


def web(events, inv):
    ev = [e for e in events if e.source == "web"]
    by_ip = defaultdict(list)
    for e in ev:
        by_ip[e.ip].append(e)
    site = next(iter(inv["sites"].values()), "")
    out, ruled_out = [], []
    meta = [e for e in ev if 200 <= e.d["status"] < 300 and META.search(e.d["query"])]
    if meta:                          # one step per site, even if every request used a new address
        s = _step("ssrf", meta, ip=meta[0].ip, host=site, facts=dict(
            plain_get=True, got_keys=any("security-credentials/" in unquote_plus(unquote_plus(e.d["query"])) for e in meta)))
        s.pro += ["The site was asked to fetch the cloud's internal key address", "The site answered with success"]
        if len({e.ip for e in meta}) > 1:
            s.pro.append(f"It was done {len(meta)} times from {len({e.ip for e in meta})} addresses")
        out.append(s)
    for ip, es in by_ip.items():
        ok = [e for e in es if 200 <= e.d["status"] < 300]
        inj = [e for e in es if SQLI.search(e.d["query"])]
        inj_ok = [e for e in inj if e in ok] if len(inj) < 5000 else []
        normal = [] if not inj_ok else [e.d["size"] for e in ev if e.d["path"] == inj_ok[0].d["path"]
                  and e.d["status"] == 200 and not SQLI.search(e.d["query"])]
        if inj_ok:
            usual = sorted(normal)[int(len(normal) * .95)] if normal else 0
            big = [e for e in inj_ok if e.d["size"] > usual]
            if big:
                s = _step("sqli", big, ip=ip, host=site, facts=dict(route=big[0].d["path"]))
                s.pro += ["Database commands were typed into a web address",
                          f"Replies were larger than 95% of normal ones for this page ({usual} bytes)"]
                out.append(s)
                inj = []
        if inj:
            ruled_out.append((ip, "Database attack tried, but no reply looked like it worked", len(inj)))
        ups = [e for e in ok if e.action in ("POST", "PUT") and "upload" in e.d["path"]]
        runs = [e for e in ok if e.action == "GET" and "/uploads/" in e.d["path"] and SHELL_EXT.search(e.d["path"])]
        if ups and runs:
            up = [u for u in ups if u.ts <= runs[0].ts][-1:]
            if up:
                s = _step("webshell", up + runs, ip=ip, host=site)
                s.pro += ["This visitor uploaded a file, then opened it as a program", "The server ran it and answered"]
                out.append(s)
        fast = _densest(es, T["probe_window"])
        misses = sum(e.d["status"] >= 400 for e in fast)
        if len(fast) >= T["probe_requests"] and misses / len(fast) > .5:
            s = _step("probe", fast, ip=ip, host=site, facts=dict(per_minute=len(fast)))
            s.pro += [f"{len(fast)} requests in one minute, {misses} of them to pages that failed"]
            out.append(s)
        elif any(SCANNER.search(e.d["ua"]) for e in es) and not inj:
            ruled_out.append((ip, "Known scanning tool, nothing it tried worked", len(es)))
        elif not inj:
            lost = {e.d["path"] for e in es if e.d["status"] >= 400}
            if len(lost) >= T["slow_probe_misses"] and sum(e.d["status"] >= 400 for e in es) / len(es) > .5:
                s = _step("probe", es, ip=ip, host=site, facts=dict(slow=True))
                s.pro += [f"One visitor asked for {len(lost)} different pages that failed, spread over time"]
                out.append(s)
        routes = defaultdict(dict)
        for e in ok:
            m = re.search(r"^(.*/)(\d+)(/.*)?$", e.d["path"])
            if m:
                routes[m[1] + "{id}" + (m[3] or "")].setdefault(int(m[2]), e)
        for route, ids in routes.items():
            if len(ids) < T["enum_ids"]:
                continue
            order = [i for i, _ in sorted(ids.items(), key=lambda kv: kv[1].ts)]
            near = sum(abs(b - a) <= 3 for a, b in zip(order, order[1:])) / (len(order) - 1)
            if near > .8:
                s = _step("enum", sorted(ids.values(), key=lambda e: e.ts), ip=ip, host=site, facts=dict(route=route))
                s.pro += [f"{len(ids)} different records opened, almost all in number order"]
                out.append(s)
    return out, ruled_out


PERSIST = {"CreateUser", "AttachUserPolicy", "PutUserPolicy", "AddUserToGroup", "CreateAccessKey", "CreateLoginProfile"}


def _gives_admin(e):
    q = e.d["req"]
    return (e.action == "AttachUserPolicy" and "AdministratorAccess" in q.get("policyArn", "")
            or e.action == "PutUserPolicy" and bool(re.search(r'"Action"\s*:\s*\[?\s*"\*"', str(q.get("policyDocument", ""))))
            or e.action == "AddUserToGroup" and "admin" in q.get("groupName", "").lower())


def cloud(events, inv, stolen=None):
    """`stolen` maps a key to the time it was read from a server's disk."""
    ev = [e for e in events if e.source == "cloud"]
    trusted = set(inv["trusted_ips"]) | {i["egress_ip"] for i in inv["instances"]} | {""}   # "" is AWS itself
    by_id = defaultdict(list)         # a server's keys change every few hours, so follow the server's role instead
    for e in ev:
        by_id[e.d["who"] if e.d["kind"] == "AssumedRole" else e.d["key"]].append(e)
    known = {}                        # identity -> (since when it is the attacker's, count known addresses too?, how we know)
    for who, es in by_id.items():
        away = [e for e in es if e.ip not in trusted]
        if away and any(who.endswith(i["id"]) for i in inv["instances"]):
            known[who] = (away[0].ts, False, "")
    for key, when in (stolen or {}).items():
        known[key] = (when, False, "This key was read from a server's disk before this")
    out = _traps(by_id, inv, trusted, known)
    todo, done = list(known), set()
    while todo:                       # follow each stolen identity to the ones it creates
        who = todo.pop()
        if who in done or who not in by_id:
            continue
        done.add(who)
        since, everything, how = known[who]
        es = [e for e in by_id[who] if e.ts >= since and (everything or e.ip not in trusted)]
        if not es:
            continue
        got = _identity(who, es, by_id[who], inv, trusted, since, everything, how)
        out += got
        for s in got:
            for g in s.gains:
                known.setdefault(g, (s.ts, True, ""))
                todo.append(g)
    for who, es in by_id.items():
        rest = es if who not in done else [e for e in es if e.ts < known[who][0] or not known[who][1] and e.ip in trusted]
        if rest:
            got = _identity(who, rest, rest, inv, trusted, None, False)
            for s in got:
                if who in done:
                    s.uses = ""      # the owner's own earlier use. Don't blame it on the thief who came later
            out += got
    return out


def _traps(by_id, inv, trusted, known):
    """Nobody honest has a reason to touch a trap, so one touch is enough. Then follow whoever touched it."""
    keys, files = set(inv["decoys"].get("keys", [])), set(inv["decoys"].get("files", []))
    out, bad_ips = [], {}
    for who, es in by_id.items():
        if who in keys:
            s = _step("trap", es, ip=es[0].ip, uses=who, facts=dict(who=es[0].d["who"]))
            s.pro += ["This key is a trap. It was planted and has no real use"]
            out.append(s)
            known[who] = (es[0].ts, True, "")
            bad_ips.update({e.ip: e.ts for e in reversed(es) if e.ip not in trusted})
    for who, es in by_id.items():
        opened = [e for e in es if e.action == "GetObject" and not e.d["error"]
                  and f"{e.d['req'].get('bucketName')}/{e.d['req'].get('key')}" in files]
        if opened and es[0].d["who"] not in inv["bulk_readers"]:
            far = [e for e in opened if e.ip not in trusted]
            s = _step("trap_file", far or opened, ip=(far or opened)[0].ip, uses=who, facts=dict(who=es[0].d["who"]))
            s.pro += ["This file is a trap. No real work leads to it"]
            if not far:
                s.facts["weight"] = 1            # a colleague in the office may just be curious
            out.append(s)
            if far:
                first = next(e.ts for e in es if e.ip not in trusted and e.ts >= far[0].ts - T["trap_back"])
                known.setdefault(who, (first, False, "Soon after, this key opened a trap file"))
        same = [e for e in es if e.ip in bad_ips and abs(e.ts - bad_ips[e.ip]) <= T["trap_back"]]
        if same and who not in keys:
            known.setdefault(who, (same[0].ts, False, "The same address had used a trap key"))
    return out


def _identity(who, es, history, inv, trusted, since, made_by_attacker, how=""):
    """Steps taken by one identity. `since` is set when it is known to be the attacker's."""
    bad, out = since is not None, []
    away = [e for e in es if e.ip not in trusted]
    ok = [e for e in es if not e.d["error"]]
    arn = es[0].d["who"]
    role = arn.split("/")[1] if es[0].d["kind"] == "AssumedRole" and "/" in arn else ""
    inst = next((i for i in inv["instances"] if role and arn.endswith(i["id"])), None)

    def add(kind, evs, why, **facts):
        s = _step(kind, evs, ip=evs[0].ip, uses=who, facts=dict(role=role, who=arn, **facts))
        s.pro.append(why)
        if bad and kind not in ("role_key_outside", "user_key_outside"):
            s.pro.append("The attacker made this account, so all it does counts" if made_by_attacker
                         else "This key was already stolen, so all it does from outside counts, at any speed")
        out.append(s)
        return s

    if away and inst:
        add("role_key_outside", away[:3], f"These keys belong to server {inst['id']}, but the calls came from {away[0].ip}")
    elif away and who.startswith("AKIA") and not made_by_attacker:
        home = [e for e in history if e.ip in trusted]
        if bad or home and home[0].ts < away[0].ts:
            add("user_key_outside", away[:3], how if bad
                else "This key had only been used from known addresses before")
    look = [e for e in (es if bad else away) if re.match("List|Describe|Get(?!Object$|CallerIdentity$)", e.action)]
    burst = look if bad else _densest([e for e in away if re.match("List|Describe|Get(?!Object$)", e.action)], T["recon_window"])
    kinds = len({e.action for e in burst})
    if kinds >= (2 if bad else T["recon_calls"]):
        hours = (burst[-1].ts - burst[0].ts) / 3600
        add("recon", burst, f"{kinds} different look-up calls " + ("within 15 minutes" if hours <= .25 else f"over {hours:.0f} hours"))
    people = defaultdict(list)
    for e in ok:
        if e.action in PERSIST and e.d["req"].get("userName"):
            people[e.d["req"]["userName"]].append(e)
    for name, rel in people.items():
        grant = any(_gives_admin(e) for e in rel)
        if bad and any(e.action != "CreateUser" for e in rel) or grant and any(e.action == "CreateUser" for e in rel):
            s = add("new_admin", rel, f"User {name} was created and given full admin rights" if grant
                    else f"User {name} was set up with new access", user=name)
            s.gains = [k for k in (x.d["res"].get("accessKey", {}).get("accessKeyId") for x in rel if x.action == "CreateAccessKey") if k]
    reads = [e for e in ok if e.action == "GetObject"]
    dense = _densest(reads, T["bulk_window"])
    far = [e for e in reads if e.ip not in trusted]
    s = None
    if bad and reads:
        s = add("bulk_read", reads, f"{len(reads)} files read from {reads[0].d['req'].get('bucketName')}")
    elif len(dense) >= T["bulk_objects"]:
        run = next(w for w in _windows(reads, T["bulk_window"]) if dense[0] in w)
        s = add("bulk_read", run, f"{len(run)} files read from {run[0].d['req'].get('bucketName')}")
        if arn in inv["bulk_readers"]:
            s.con += ["This account is listed as a bulk reader, such as a backup job"]
    elif len(far) >= T["bulk_objects"]:
        # Slow reading by an account nobody has reason to doubt. Worth a look, not proof, so it only goes on the watch list.
        s = add("bulk_read", far, f"{len(far)} files read slowly from unknown addresses", weight=1)
    if s:
        s.facts["bucket"] = s.events[0].d["req"].get("bucketName")
    for e in ok:
        if e.action in ("StopLogging", "DeleteTrail"):
            add("stop_logging", [e], "Turning off the log hides whatever comes next")
        if e.action == "ModifySnapshotAttribute":
            items = e.d["req"].get("createVolumePermission", {}).get("add", {}).get("items", [])
            for acct in [a.get("userId") for a in items]:
                s = add("share_snapshot", [e], f"A disk copy was shared with account {acct}", account=acct)
                if acct in inv["approved_accounts"]:
                    s.con += [f"Account {acct} is on the approved list"]
    return out


def host(events, inv):
    ev = [e for e in events if e.source == "host"]
    out, spray_by_ip = [], {}
    fails = defaultdict(list)
    for e in ev:
        if e.action == "login_failed":
            fails[e.ip].append(e)
    for ip, es in fails.items():
        d = _densest(es, T["spray_window"])
        users = {e.d["user"] for e in d}
        if len(d) >= T["spray_fails"] and len(users) >= T["spray_users"]:
            s = _step("spray", d, ip=ip, host=d[0].d["host"])
            s.pro += [f"{len(d)} failed logins across {len(users)} users in half an hour"]
            out.append(s)
            spray_by_ip[ip] = s
    safe = _own_addresses(ev) | set(inv["trusted_ips"])
    slow = _slow_spray(ev, spray_by_ip, set(inv["trusted_ips"]))
    if slow:
        out.append(slow)
    sends = defaultdict(list)
    for e in ev:
        h, u = e.d.get("host", ""), e.d.get("user", "")
        if e.action == "login_ok" and e.ip in spray_by_ip and e.ts >= spray_by_ip[e.ip].ts:
            s = _step("login", [e], ip=e.ip, host=h, facts=dict(method=e.d.get("method"), user=u))
            s.pro += [f"{u} logged in from the same address that was guessing passwords"]
        elif slow and e.action == "login_ok" and e.ip not in safe and u in slow.facts["users"] \
                and e.ts >= slow.facts["sure_at"]:
            s = _step("login", [e], ip=e.ip, host=h, facts=dict(method=e.d.get("method"), user=u))
            s.pro += [f"{u} was one of the users being guessed, and this is not an address they normally use"]
        elif e.action == "file_read" and e.d.get("path", "").endswith("/.aws/credentials") \
                and e.d.get("program") not in ("aws", "backup-agent"):
            key = inv["stored_keys"].get(h, "")
            s = _step("cred_file", [e], host=h, gains=[key] if key else [], facts=dict(program=e.d.get("program"), user=u))
            s.pro += [f"The key file was opened with '{e.d.get('program')}', not the normal cloud tool"]
        elif e.action == "process_start" and e.d.get("parent") in ("php-fpm", "nginx", "httpd", "java") \
                and e.d.get("program") in ("sh", "bash", "dash"):
            s = _step("shell", [e], host=h, facts=dict(user=u))
            s.pro += [f"{e.d['parent']} does not normally start a shell"]
        elif e.action == "file_write" and re.match(r"/etc/cron|/var/spool/cron", e.d.get("path", "")):
            s = _step("cron", [e], host=h, facts=dict(user=u))
            s.pro += [f"{u} wrote a scheduled job at {e.d['path']}"]
        elif e.action == "net_out" and e.d.get("dst_ip") not in inv["trusted_ips"]:
            sends[(h, u, e.d.get("dst_ip"))].append(e)
            continue
        else:
            continue
        out.append(s)
    for (h, u, dst), es in sends.items():
        broken = [s.ts for s in out if s.kind == "shell" and s.host == h and s.facts["user"] == u]
        after = [e for e in es if broken and e.ts >= min(broken)]
        total = sum(e.d.get("bytes", 0) for e in after or es)
        if after or total >= T["exfil_bytes"]:       # small pieces add up, and a broken-into server gets no allowance
            s = _step("exfil", after or es, host=h, facts=dict(user=u, dst=dst))
            s.pro += [f"{total // 1_000_000} MB went to {dst} in {len(after or es)} transfers. It is not a known address"]
            out.append(s)
    _look_back(ev, out, safe)
    merged = []                       # several shells from one break-in are one step
    for s in sorted(out, key=lambda s: s.ts):
        prev = next((m for m in merged if m.kind == s.kind == "shell" and m.host == s.host and s.ts - m.end < 3600), None)
        if prev:
            prev.events += s.events
            prev.end = s.end
        else:
            merged.append(s)
    return merged


def _own_addresses(ev):
    """Addresses that belong to one person: nobody else tries them, and they sign in there on several days."""
    users, days = defaultdict(set), defaultdict(set)
    for e in ev:
        if e.action in ("login_ok", "login_failed"):
            users[e.ip].add(e.d.get("user"))
        if e.action == "login_ok":
            days[e.ip].add(int(e.ts // 86400))
    return {ip for ip, d in days.items() if len(d) >= T["own_days"] and len(users[ip]) == 1}


def _look_back(ev, out, safe):
    """A key was stolen on a server. Find the sign-in that led to it, even if the guessing was too quiet to notice."""
    for theft in [s for s in out if s.kind == "cred_file"]:
        if any(s.kind == "login" and s.host == theft.host and s.ts <= theft.ts for s in out):
            continue
        near = [e for e in ev if e.action == "login_ok" and e.d.get("host") == theft.host and e.ip not in safe
                and 0 <= theft.ts - e.ts <= T["look_back"]]
        if not near:
            continue
        e = near[-1]
        s = _step("login", [e], ip=e.ip, host=theft.host, facts=dict(method=e.d.get("method"), user=e.d.get("user")))
        s.pro += ["This was the last sign-in from an unknown address before the key was stolen"]
        out.append(s)
        tries = [x for x in ev if x.action == "login_failed" and x.ip == e.ip and x.ts <= e.ts]
        if len(tries) >= 3 and len({x.d.get("user") for x in tries}) >= 2 and not any(p.kind == "spray" and p.ip == e.ip for p in out):
            p = _step("spray", tries, ip=e.ip, host=theft.host)
            p.pro += [f"{len(tries)} failed logins from the address that then got in"]
            out.append(p)


def _slow_spray(ev, already, trusted):
    """Guesses spread over many addresses and days. Someone mistyping from their own address is left out."""
    ins = {(e.ip, e.d.get("user")) for e in ev if e.action == "login_ok"}
    fails = [e for e in ev if e.action == "login_failed" and e.ip not in trusted and e.ip not in already
             and (e.ip, e.d.get("user")) not in ins]
    run = _densest(fails, T["slow_spray_window"])
    users = {e.d["user"] for e in run}
    if len(run) < T["spray_fails"] or len(users) < T["spray_users"] or len({e.ip for e in run}) < T["slow_spray_ips"]:
        return None
    sure = run[T["spray_fails"] - 1].ts
    s = _step("spray", run, ip=run[0].ip, host=run[0].d["host"], facts=dict(
        users=users, sure_at=sure))
    s.pro += [f"{len(run)} failed logins across {len(users)} users from {len({e.ip for e in run})} addresses, spread over days"]
    return s


def challenge(steps, inv):
    """Argue the other side. A step is explained only by a written record, never by a guess."""
    trusted = set(inv["trusted_ips"]) | {i["egress_ip"] for i in inv["instances"]}
    for s in steps:
        actions = {e.action for e in s.events}
        who = s.facts.get("who") or s.facts.get("user", "")
        for c in inv["changes"]:
            if c["who"] == who and actions <= set(c["actions"]) and c["from"] <= iso(s.ts) <= c["to"]:
                s.con.append(f"Approved change {c['id']} covers this person, action and time")
        if s.ip in trusted:
            s.con.append("Came from a known company address")
        recorded = [c for c in s.con if c.startswith(("Approved change", "This account is listed", "Account "))]
        s.explained = bool(recorded) and (not s.ip or s.ip in trusted)
        if recorded and not s.explained:
            s.pro.append("The paperwork matches, but the address is unknown, so it still counts")
        if not s.con:
            s.con.append("No approved change, listed job or known address explains this")
    return steps


def detect(events, inv):
    w, ruled = web(events, inv)
    h = host(events, inv)
    stolen = {}
    for s in h:
        for k in s.gains:
            stolen[k] = min(s.ts, stolen.get(k, s.ts))
    steps = challenge(w + cloud(events, inv, stolen) + h, inv)
    steps.sort(key=lambda s: (s.ts, s.end))
    return steps, ruled
