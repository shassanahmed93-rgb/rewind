import json
from pathlib import Path
import pytest
from rewind import casefile, replay
from rewind.__main__ import analyse, investigate, save_case
from rewind.detect import KINDS
from rewind.dashboard import render
from rewind.story import dependencies
from scenarios.generate import make


@pytest.fixture(scope="session")
def logs(tmp_path_factory):
    t = tmp_path_factory.mktemp("d")
    for n in ("storefront", "nightlogin", "machinespeed", "quietweek", "sloppyadmin"):
        make(n, 3, t / "logs", t / "answers")
    return t / "logs"


def story(logs, name):
    r = investigate(logs / name)
    assert len(r["stories"]) == 1
    return r["stories"][0], r["inv"]


def at(g, kind):
    return next(i for i, s in enumerate(g) if s.kind == kind)


def test_quiet_week_raises_nothing_but_explains_the_admin(logs):
    r = investigate(logs / "quietweek")
    assert r["stories"] == []
    assert {"new_admin", "bulk_read", "share_snapshot"} <= {s.kind for s in r["steps"] if s.explained}


def test_known_weakness_untracked_admin_is_a_false_alarm(logs):
    assert len(investigate(logs / "sloppyadmin")["stories"]) == 1


def test_no_controls_means_every_step_runs(logs):
    for n in ("storefront", "nightlogin", "machinespeed"):
        g, inv = story(logs, n)
        assert {r["status"] for r in replay.replay(g, set(), inv)} == {"ran"}


@pytest.mark.parametrize("name,control,kind", [("storefront", "imdsv2", "ssrf"), ("storefront", "least", "new_admin"),
    ("nightlogin", "mfa", "login"), ("nightlogin", "nokeys", "cred_file"), ("nightlogin", "guard", "share_snapshot"),
    ("machinespeed", "upload", "webshell")])
def test_control_blocks_its_step_and_the_harm(logs, name, control, kind):
    g, inv = story(logs, name)
    r = replay.replay(g, {control}, inv)
    assert r[at(g, kind)] == dict(status="blocked", by=control)
    assert all(r[i]["status"] in ("blocked", "lost") for i, s in enumerate(g) if s.kind in replay.HARM)


def test_retention_and_unrelated_controls_get_no_credit(logs):
    g, inv = story(logs, "machinespeed")
    for c in ("keep", "imdsv2", "mfa", "least", "nokeys", "guard", "alert"):
        assert {r["status"] for r in replay.replay(g, {c}, inv)} == {"ran"}


def test_control_needs_matching_facts(logs):
    g, inv = story(logs, "nightlogin")
    s = g[at(g, "login")]
    old, s.facts["method"] = s.facts["method"], "security-key"
    assert not replay.blocks("mfa", s, inv)
    s.facts["method"] = old


def test_alert_depends_on_response_time(logs):
    g, inv = story(logs, "storefront")
    i = at(g, "bulk_read")
    assert replay.replay(g, {"alert"}, inv, 5)[i]["status"] == "contained"
    assert replay.replay(g, {"alert"}, inv, 60)[i]["status"] == "ran"


def test_alert_gets_no_credit_if_the_admin_was_never_made(logs):
    g, inv = story(logs, "storefront")
    r = replay.replay(g, {"alert", "least"}, inv, 5)
    assert not any(x["by"] == "alert" for x in r)


def test_more_controls_never_help_the_attacker(logs):
    for n in ("storefront", "nightlogin", "machinespeed"):
        g, inv = story(logs, n)
        d = dependencies(g)
        live = [sum(c == "." for c in x) for x in replay.all_replays(g, inv)["15"]]
        for m in range(2 ** len(replay.IDS)):
            for b in range(len(replay.IDS)):
                assert live[m | 1 << b] <= live[m]


def test_paperwork_from_unknown_address_is_not_trusted(logs, tmp_path):
    f = tmp_path / "x"
    f.mkdir()
    for p in (logs / "quietweek").iterdir():
        t = p.read_text(encoding="utf-8")
        if p.name == "cloudtrail.jsonl":
            t = "\n".join(l.replace("192.0.2.10", "198.51.100.9") if "new-starter" in l else l for l in t.splitlines())
        (f / p.name).write_text(t, encoding="utf-8")
    s = next(s for s in investigate(f)["steps"] if s.kind == "new_admin")
    assert not s.explained


def test_bad_lines_are_counted_not_fatal(tmp_path):
    (tmp_path / "access.log").write_text("rubbish\n")
    (tmp_path / "cloudtrail.jsonl").write_text('{"half":\n[]\n{"eventTime":"x","eventName":"y"}\n')
    r = investigate(tmp_path)
    assert r["bad"] == 4 and r["stories"] == []


def test_missing_log_hides_steps(logs):
    c = analyse(logs / "storefront")[1]["cases"][0]
    assert c["blind"]["cloud"]["missed"] and not c["blind"]["host"]["missed"]


def test_case_file_detects_edits_removal_and_wrong_end(logs, tmp_path):
    c = analyse(logs / "storefront")[1]["cases"][0]
    f = tmp_path / "case.jsonl"
    head = save_case(logs / "storefront", c, f)
    assert casefile.verify(f, head)[0]
    lines = f.read_text(encoding="utf-8").splitlines()
    f.write_text("\n".join(lines).replace("Copied", "x").replace("bulk", "bulc"), encoding="utf-8")
    assert not casefile.verify(f)[0]
    f.write_text("\n".join(lines[:2] + lines[3:]), encoding="utf-8")
    assert not casefile.verify(f)[0]
    f.write_text("\n".join(lines[:-1]), encoding="utf-8")
    assert casefile.verify(f)[0] and not casefile.verify(f, head)[0]


def test_dashboard_cannot_be_broken_by_log_text(tmp_path, logs):
    f = tmp_path / "x"
    f.mkdir()
    for p in (logs / "storefront").iterdir():
        (f / p.name).write_text(p.read_text(encoding="utf-8").replace("%2Fshop-web", "%2Fshop-web</script><script>alert(1)"), encoding="utf-8")
    html = Path(render(f, tmp_path / "d.html")).read_text(encoding="utf-8")
    assert html.count("</script>") == 1 and "innerHTML" not in html


def test_detector_never_reads_answers():
    for p in Path("rewind").glob("*.py"):
        assert "answers" not in p.read_text(encoding="utf-8").lower().replace("shows answers", "").replace("reads its answers", "")


@pytest.fixture(scope="session")
def slow(tmp_path_factory):
    t = tmp_path_factory.mktemp("s")
    for n in ("slowkeys", "slowguess", "slowweb", "crowded", "unseentheft", "traveller", "homeworkers"):
        make(n, 3, t / "logs", t / "answers")
    return t


@pytest.mark.parametrize("name", ["slowkeys", "slowguess", "slowweb", "crowded"])
def test_going_slowly_does_not_hide_an_attack(slow, name):
    want = json.loads((slow / "answers" / f"{name}.json").read_text())["steps"]
    g, _ = story(slow / "logs", name)
    assert {s.kind for s in g} == set(want)
    assert all({e.ref for e in s.events} & set(want[s.kind]) for s in g)


def test_busy_honest_staff_raise_nothing(slow):
    for n in ("traveller", "homeworkers"):
        assert investigate(slow / "logs" / n)["stories"] == []


def test_known_limit_unseen_theft_is_watched_not_alerted(slow):
    r = investigate(slow / "logs" / "unseentheft")
    assert r["stories"] == [] and any(s.kind == "bulk_read" for g in r["watch"] for s in g)


def test_slow_attack_is_still_stopped_by_the_right_control(slow):
    g, inv = story(slow / "logs", "slowkeys")
    assert replay.replay(g, {"imdsv2"}, inv)[0]["status"] == "blocked"
    r = replay.replay(g, {"least"}, inv)
    assert r[at(g, "new_admin")]["status"] == "blocked" and r[at(g, "bulk_read")]["status"] == "lost"


def test_server_working_normally_is_not_blamed_after_a_theft(slow):
    g, _ = story(slow / "logs", "slowkeys")
    assert not any(e.ip == "192.0.2.80" for s in g for e in s.events)
