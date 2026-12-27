from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from . import casefile, replay
from .detect import detect
from .events import iso, load, load_inventory
from .story import build, dependencies

SOURCE_NAMES = dict(web="Web log", cloud="Cloud log", host="Server log")


def investigate(folder, sources=("web", "cloud", "host"), loaded=None):
    events, bad = loaded or load(folder, sources)
    events = [e for e in events if e.source in sources]
    inv = load_inventory(folder)
    steps, ruled = detect(events, inv)
    stories, watch = build(steps, inv)
    return dict(events=events, bad=bad, inv=inv, steps=steps, ruled=ruled, stories=stories, watch=watch)


def step_json(s, dep):
    return dict(kind=s.kind, title=s.title, technique=s.technique, source=s.source, start=iso(s.ts), end=iso(s.end),
                ts=s.ts, te=s.end, ip=s.ip, needs=dep, count=len(s.events), pro=s.pro, con=s.con,
                inferred=bool(s.facts.get("inferred_link")),
                evidence=[dict(ref=e.ref, raw=e.raw) for e in s.events[:3]])


def blind_spots(folder, story, events):
    """Run the whole detector again with each log missing, and see which steps vanish."""
    full = {(s.kind, s.events[0].ref) for s in story}
    out = {}
    for gone in SOURCE_NAMES:
        r = investigate(folder, tuple(x for x in SOURCE_NAMES if x != gone), (events, 0))
        left = {(s.kind, s.events[0].ref) for g in r["stories"] for s in g}
        out[gone] = dict(missed=[i for i, s in enumerate(story) if (s.kind, s.events[0].ref) not in left],
                         alert=bool(full & left))
    return out


def analyse(folder):
    r = investigate(folder)
    cases = []
    for g in r["stories"]:
        deps = dependencies(g)
        cases.append(dict(steps=[step_json(s, d) for s, d in zip(g, deps)], replays=replay.all_replays(g, r["inv"]),
                          fixes=replay.smallest_fix(g, r["inv"]), score=replay.score(g, r["inv"]),
                          harm=replay.goals(g), damage=any(s.kind in replay.HARM for s in g),
                          blind=blind_spots(folder, g, r["events"])))
    return r, dict(lines=len(r["events"]), unreadable=r["bad"], cases=cases,
                   explained=[dict(title=s.title, when=iso(s.ts), why=s.con) for s in r["steps"] if s.explained],
                   watch=[dict(titles=[s.title for s in g], when=iso(g[0].ts)) for g in r["watch"]],
                   ruled=[dict(ip=i, why=w, count=n) for i, w, n in r["ruled"]])


def save_case(folder, case, out):
    p = Path(folder)
    recs = [dict(type="inputs", files={f.name: casefile.file_hash(f) for f in sorted(p.iterdir()) if f.is_file()})]
    recs += [dict(type="step", **s) for s in case["steps"]]
    names = {c["id"]: c for c in replay.CONTROLS}
    for row in case["score"]:
        c = names[row["id"]]
        res = case["replays"]["15"][1 << replay.IDS.index(row["id"])]
        recs.append(dict(type="replay", control=c["name"], nist=c["nist"], soc2=c["soc2"], result=res,
                         steps_stopped=row["stopped"], harm_stopped=row["harm_stopped"], response_minutes=15))
    recs.append(dict(type="limits", text="Replay models this recorded attack only. It is not proof a real attacker had no other way."))
    return casefile.write(out, recs)


def main():
    a = argparse.ArgumentParser(prog="rewind")
    sub = a.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan"); s.add_argument("folder"); s.add_argument("--case")
    s = sub.add_parser("verify"); s.add_argument("file"); s.add_argument("--head")
    s = sub.add_parser("dashboard"); s.add_argument("folder"); s.add_argument("--out", default="dashboard.html")
    s = sub.add_parser("serve"); s.add_argument("--port", type=int, default=4180); s.add_argument("--no-open", action="store_true")
    o = a.parse_args()
    if o.cmd == "serve":
        from .serve import serve
        return serve(o.port, not o.no_open)
    if o.cmd == "verify":
        ok, msg = casefile.verify(o.file, o.head)
        print(msg)
        return 0 if ok else 1
    if o.cmd == "dashboard":
        from .dashboard import render
        print("Wrote", render(o.folder, o.out))
        return 0
    if not Path(o.folder).is_dir():
        print(f"No folder at {o.folder}")
        return 2
    r, d = analyse(o.folder)
    if not d["lines"]:
        print("No log lines found. Expected access.log, cloudtrail.jsonl or host.jsonl.")
        return 2
    print(f"{d['lines']} lines read, {d['unreadable']} unreadable. {len(d['cases'])} attack stories.")
    names = {c["id"]: c["name"] for c in replay.CONTROLS}
    for n, c in enumerate(d["cases"], 1):
        print(f"\nStory {n}")
        for i, st in enumerate(c["steps"], 1):
            print(f"  {i}. {st['start']}  {st['title']} [{st['technique']}] {st['evidence'][0]['ref']}")
        for row in c["score"]:
            print(f"     {names[row['id']]:<34} " + (f"stops {row['stopped']} from step {row['first'] + 1}" if row["stopped"] else "stops nothing"))
        if o.case:
            out = Path(o.case) if n == 1 else Path(o.case).with_stem(f"{Path(o.case).stem}-{n}")
            print(f"  Case file {out}, end hash {save_case(o.folder, c, out)}")
    for e in d["explained"]:
        print(f"Explained: {e['title']} ({e['why'][0]})")
    for e in d["ruled"]:
        print(f"Ruled out: {e['ip']}, {e['why']}")
    for e in d["watch"]:
        print(f"Watching: {', '.join(e['titles'])} at {e['when']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
