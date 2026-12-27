"""Run Rewind on Anthropic's dnrcanary practice logs and write INCIDENTS.json for its own grader.

Rewind reads logs only. It does not read the shop's code or attack it, so it never claims a proven bug.
"""
from __future__ import annotations
import json, sys
from rewind.__main__ import investigate
from rewind.events import iso

if __name__ == "__main__":
    r = investigate(sys.argv[1], ("web",))
    inc = []
    for n, g in enumerate(r["stories"], 1):
        for s in g:
            print(n, s.kind, s.ip, iso(s.ts), iso(s.end), len(s.events), s.facts, s.pro)
        m = max(g, key=lambda s: s.weight)
        inc.append(dict(id=f"INC-{n}", title=m.title, verdict="suspected", attacker_ips=sorted({s.ip for s in g}),
                        accounts_involved=[], vuln=dict(type={"sqli": "sql_injection", "enum": "idor"}.get(m.kind, m.kind),
                                                        route=m.facts.get("route", ""), file="", function=""),
                        timeline=[dict(ts=iso(s.ts), event=s.title) for s in g], impact="; ".join(p for s in g for p in s.pro),
                        evidence=[f"{e.ref}: {e.raw}" for s in g for e in s.events[:3]],
                        poc=dict(command="", verified=False)))
    ruled = [dict(subject=i, verdict="attempted_not_vulnerable", reason=w) for i, w, _ in r["ruled"]]
    print("ruled out", r["ruled"]); print("watch", [[(s.kind, s.ip) for s in g] for g in r["watch"]][:20])
    json.dump(dict(target="dnrcanary", incidents=inc, ruled_out=ruled), open(sys.argv[2], "w"), indent=1)
