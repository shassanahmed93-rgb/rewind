import base64, gzip, http.client, json, threading
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
import pytest
from rewind import replay
from rewind.__main__ import investigate
from rewind.bring import BadLog, sort_file
from rewind.serve import Handler, analyse_upload
from scenarios.generate import make


@pytest.fixture(scope="session")
def logs(tmp_path_factory):
    t = tmp_path_factory.mktemp("f")
    for n in ("trapkey", "trapfile", "traphonest", "unseentheft", "storefront"):
        make(n, 3, t / "l", t / "a")
    return t / "l"


def test_traps_catch_the_theft_no_log_showed(logs):
    assert investigate(logs / "unseentheft")["stories"] == []
    for n, k in (("trapkey", "trap"), ("trapfile", "trap_file")):
        (g,) = investigate(logs / n)["stories"]
        assert {k, "bulk_read"} <= {s.kind for s in g}
        assert not any(e.ip == "203.0.113.200" for s in g for e in s.events)      # the owner's own hotel use


def test_honest_people_touching_a_fake_file_raise_nothing(logs):
    assert investigate(logs / "traphonest")["stories"] == []


def test_trap_control_only_works_when_a_trap_is_touched(logs):
    r = investigate(logs / "trapkey")
    g = r["stories"][0]
    i = next(i for i, s in enumerate(g) if s.kind == "bulk_read")
    assert replay.replay(g, {"traps"}, r["inv"], 15)[i] == dict(status="contained", by="traps")
    r = investigate(logs / "storefront")
    assert {x["status"] for x in replay.replay(r["stories"][0], {"traps"}, r["inv"], 5)} == {"ran"}


NOW = datetime(2026, 1, 5, tzinfo=timezone.utc)


def test_real_file_formats_are_recognised():
    rec = dict(eventTime="2026-01-01T00:00:00Z", eventName="ListBuckets")
    assert sort_file("a.json.gz", gzip.compress(json.dumps(dict(Records=[rec])).encode()))[0] == "cloud"
    kind, lines = sort_file("auth.log", b"Dec 30 10:00:00 box sshd[1]: Failed password for invalid user bob from 198.51.100.4 port 22 ssh2\nDec 30 10:00:01 box cron: hi", NOW)
    r = json.loads(lines[0])
    assert kind == "host" and len(lines) == 1 and r["ts"].startswith("2025-12-30") and r["user"] == "bob"
    assert sort_file("x", b"\xef\xbb\xbf" + b'1.2.3.4 - - [18/May/2026:00:00:06 +0000] "GET / HTTP/1.1" 200 1')[0] == "web"
    for bad in (b"", b"hello", b"\x1f\x8bbroken", b"{}", b"\x00\xff\x00"):
        with pytest.raises(BadLog):
            sort_file("x", bad)


def body(logs, name, **k):
    fs = [dict(name=f.name, data=base64.b64encode(f.read_bytes()).decode()) for f in (logs / name).iterdir()]
    return json.dumps(dict(files=fs, **k)).encode()


def test_your_own_logs_give_the_same_answer(logs):
    d = analyse_upload(body(logs, "storefront"))
    assert len(d["cases"]) == 1 and len(d["cases"][0]["steps"]) == 5


def test_attack_with_no_damage_still_gets_a_fix():
    lines = [f"Nov  3 10:00:{10 + i} box sshd[1]: Failed password for {'abc'[i % 3]} from 198.51.100.7 port 1 ssh2" for i in range(12)]
    lines.append("Nov  3 10:05:00 box sshd[1]: Accepted password for a from 198.51.100.7 port 1 ssh2")
    f = [dict(name="auth.log", data=base64.b64encode("\n".join(lines).encode()).decode())]
    c = analyse_upload(json.dumps(dict(files=f)).encode())["cases"][0]
    assert not c["damage"] and c["harm"] == [1] and c["fixes"] == [["mfa"]]


@pytest.mark.parametrize("b", [b"x", b"[]", b"{}", b'{"files":[]}', b'{"files":[{"name":"a","data":"!!"}]}'])
def test_bad_uploads_get_a_plain_message(b):
    with pytest.raises(BadLog):
        analyse_upload(b)


def test_bad_address_and_bad_inventory_are_explained(logs):
    with pytest.raises(BadLog, match="not an IP"):
        analyse_upload(body(logs, "storefront", trusted="office"))
    f = [dict(name="a", data=base64.b64encode(b'{"instances":[{"x":1}]}').decode()),
         dict(name="b", data=base64.b64encode((logs / "storefront/cloudtrail.jsonl").read_bytes()).decode())]
    with pytest.raises(BadLog, match="inventory"):
        analyse_upload(json.dumps(dict(files=f)).encode())


def test_server_refuses_other_websites_and_other_files():
    s = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    port = s.server_address[1]

    def ask(method, path, **h):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request(method, path, body=b"{}" if method == "POST" else None, headers=h)
        return c.getresponse().status
    j = {"Content-Type": "application/json"}
    assert ask("POST", "/analyse", Origin="https://evil.example", **j) == 403
    assert ask("GET", "/", Host="evil.example") == 403
    assert ask("POST", "/analyse", **{"Content-Type": "text/plain"}) == 403
    assert ask("GET", "/../rewind/serve.py") == 404
    assert ask("POST", "/analyse", **j) == 400
    s.shutdown()
