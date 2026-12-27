"""Make fictional logs with a hidden attack. All names, addresses and keys are invented.

Answers go to a separate folder that the detector is never given.
"""
from __future__ import annotations
import argparse, json, random
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

DAY0 = datetime(2026, 11, 16, tzinfo=timezone.utc).timestamp()
OFFICE, SERVER, INST = "192.0.2.10", "192.0.2.80", "i-0example0shop"
ROLE_ARN = f"arn:aws:sts::111122223333:assumed-role/shop-web/{INST}"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/142.0"
USER = "arn:aws:iam::111122223333:user/"


def z(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class World:
    def __init__(self, seed):
        self.r = random.Random(seed)
        self.rows = {"access.log": [], "cloudtrail.jsonl": [], "host.jsonl": []}
        self.inv = dict(
            trusted_ips=[OFFICE], sites={"shop": "web-1"}, approved_accounts=["444455556666"],
            instances=[dict(id=INST, host="web-1", role="shop-web", egress_ip=SERVER)],
            app_roles={"shop-web": {"GetObject": ["shop-images"], "PutObject": ["shop-images"]}},
            decoys=dict(keys=["AKIAEXAMPLEDECOY"], files=["customer-files/admin-passwords-old.xlsx"]),
            stored_keys={"jump-1": "AKIAEXAMPLEDEPLOY"}, bulk_readers=[USER + "backup"],
            changes=[dict(id="CHG-1042", who=USER + "mira", actions=["CreateUser", "AttachUserPolicy", "CreateAccessKey"],
                          **{"from": z(DAY0 + 9 * 3600), "to": z(DAY0 + 18 * 3600)})])

    def web(self, ts, ip, path, status=200, size=None, method="GET", ua=UA, tag=None):
        when = datetime.fromtimestamp(ts, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
        size = self.r.randint(400, 9000) if size is None else size
        self.rows["access.log"].append((ts, f'{ip} - - [{when}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"', tag))

    def cloud(self, ts, ip, key, who, name, req=None, res=None, error=None, tag=None):
        rec = dict(eventTime=z(ts), eventName=name, sourceIPAddress=ip, requestParameters=req, responseElements=res,
                   userIdentity=dict(type="AssumedRole" if "assumed-role" in who else "IAMUser", arn=who, accessKeyId=key))
        if error:
            rec["errorCode"] = error
        self.rows["cloudtrail.jsonl"].append((ts, json.dumps(rec), tag))

    def host(self, ts, host, event, tag=None, **k):
        self.rows["host.jsonl"].append((ts, json.dumps(dict(ts=z(ts), host=host, event=event, **k)), tag))

    def save(self, folder: Path, answers: Path, name: str, story: bool):
        out = folder / name
        out.mkdir(parents=True, exist_ok=True)
        truth = {}
        for fn, rows in self.rows.items():
            rows.sort(key=lambda x: x[0])
            (out / fn).write_text("".join(l + "\n" for _, l, _ in rows), encoding="utf-8", newline="\n")
            for n, (_, _, tag) in enumerate(rows, 1):
                if tag:
                    truth.setdefault(tag, []).append(f"{fn}:{n}")
        (out / "inventory.json").write_text(json.dumps(self.inv, indent=1), encoding="utf-8", newline="\n")
        answers.mkdir(parents=True, exist_ok=True)
        (answers / f"{name}.json").write_text(json.dumps(dict(attack=story, steps=truth)), encoding="utf-8", newline="\n")


def background(w: World, days=3):
    """Normal days, including things that look bad but are not."""
    r = w.r
    for _ in range(900 * days):
        ip = f"203.0.113.{r.randint(1, 120)}"
        p = r.choice(["/", "/products", f"/products/{r.randint(1, 60)}", "/cart", "/search?q=" + r.choice(["lamp", "o'neil", "desk"])])
        w.web(DAY0 + r.random() * days * 86400, ip, p, r.choices([200, 304, 404], [90, 6, 4])[0])
    for d in range(days):
        t = DAY0 + d * 86400
        for i in range(r.randint(120, 300)):         # nightly backup reads a lot
            w.cloud(t + 3600 + i * 5, OFFICE, "AKIAEXAMPLEBACKUP", USER + "backup", "GetObject", dict(bucketName="customer-files", key=f"c/{i}"))
        for i in range(40):                           # the shop reads its own pictures
            w.cloud(t + r.random() * 86400, SERVER, f"ASIAEXAMPLESHOP{d}", ROLE_ARN, "GetObject", dict(bucketName="shop-images", key=f"p/{i}"))
        for i in range(6):
            w.cloud(t + 9 * 3600 + r.random() * 8 * 3600, OFFICE, "AKIAEXAMPLEDEPLOY", USER + "deploy", "DescribeInstances")
            u = r.choice(["mira", "jon", "ade", "lee"])
            tt = t + 8 * 3600 + r.random() * 9 * 3600
            if r.random() < .5:
                w.host(tt - 20, "jump-1", "login_failed", user=u, src_ip=OFFICE, method="password")
            w.host(tt, "jump-1", "login_ok", user=u, src_ip=OFFICE, method="password")
        w.host(t + 7200, "jump-1", "file_read", user="root", program="backup-agent", path="/home/deploy/.aws/credentials")
        w.host(t + 7300, "web-1", "net_out", user="root", dst_ip=OFFICE, bytes=60_000_000)
    t = DAY0 + 10 * 3600                              # approved: a real new admin with a ticket
    m = ("AKIAEXAMPLEMIRA", USER + "mira")
    w.cloud(t, OFFICE, *m, "CreateUser", dict(userName="new-starter"))
    w.cloud(t + 40, OFFICE, *m, "AttachUserPolicy", dict(userName="new-starter", policyArn="arn:aws:iam::aws:policy/AdministratorAccess"))
    w.cloud(t + 7200, OFFICE, *m, "ModifySnapshotAttribute", dict(snapshotId="snap-dr", createVolumePermission=dict(add=dict(items=[dict(userId="444455556666")]))))
    for i, a in enumerate(["ListBuckets", "DescribeInstances", "ListUsers"]):   # someone working from a hotel
        w.cloud(DAY0 + 1.8 * 86400 + i * 60, "203.0.113.200", *m, a)
    for i in range(r.randint(60, 140)):               # loud scanner that gets nothing
        w.web(DAY0 + 86400 + i * 2, "203.0.113.250", "/" + r.choice(["admin", "wp-login", "test"]) + str(i), 404, 180, ua="Nikto/2.5")


def storefront(w: World):
    """Web request trick -> server keys -> new admin -> customer files copied."""
    r, ip, t = w.r, f"198.51.100.{w.r.randint(2, 250)}", DAY0 + 86400 + 2 * 3600 + w.r.random() * 3600
    meta = "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
    for i, p in enumerate([meta, meta + "shop-web"]):
        w.web(t + i * 25, ip, "/preview?url=" + quote(p, safe=""), 200, 900, tag="ssrf")
    key = "ASIAEXAMPLESTOLEN"
    t += r.randint(120, 600)
    w.cloud(t, ip, key, ROLE_ARN, "GetCallerIdentity", tag="role_key_outside")
    calls = ["ListBuckets", "ListUsers", "ListRoles", "DescribeInstances", "ListAttachedRolePolicies", "DescribeSnapshots", "GetBucketAcl", "ListKeys"]
    for i, a in enumerate(calls[:r.randint(3, 8)]):
        w.cloud(t + 60 + i * 30, ip, key, ROLE_ARN, a, tag="recon")
    t += r.randint(600, 1200)
    new = r.choice(["svc-monitor", "aws-support", "cloud-sync"])
    w.cloud(t, ip, key, ROLE_ARN, "CreateUser", dict(userName=new), tag="new_admin")
    w.cloud(t + 20, ip, key, ROLE_ARN, "AttachUserPolicy", dict(userName=new, policyArn="arn:aws:iam::aws:policy/AdministratorAccess"), tag="new_admin")
    w.cloud(t + 45, ip, key, ROLE_ARN, "CreateAccessKey", dict(userName=new), dict(accessKey=dict(accessKeyId="AKIAEXAMPLENEWADMIN")), tag="new_admin")
    t += r.randint(1100, 1900)
    for i in range(r.randint(40, 400)):
        w.cloud(t + i * 4, ip, "AKIAEXAMPLENEWADMIN", USER + new, "GetObject", dict(bucketName="customer-files", key=f"c/{i}"), tag="bulk_read")


def nightlogin(w: World):
    """Guessed password -> key found on a server -> logging off -> disk copy shared."""
    r, ip, t = w.r, f"198.51.100.{w.r.randint(2, 250)}", DAY0 + 86400 + 23 * 3600
    for i in range(r.randint(6, 40)):
        w.host(t + i * 20, "jump-1", "login_failed", user=r.choice(["root", "mira", "jon", "ade", "lee", "deploy"]), src_ip=ip, method="password", tag="spray")
    t += 40 * 20 + 60
    w.host(t, "jump-1", "login_ok", user="ade", src_ip=ip, method="password", tag="login")
    t += r.randint(120, 500)
    w.host(t, "jump-1", "file_read", user="ade", program="cat", path="/home/deploy/.aws/credentials", tag="cred_file")
    k = ("AKIAEXAMPLEDEPLOY", USER + "deploy")
    t += r.randint(200, 900)
    w.cloud(t, ip, *k, "GetCallerIdentity", tag="user_key_outside")
    t += r.randint(60, 300)
    w.cloud(t, ip, *k, "StopLogging", dict(name="main-trail"), tag="stop_logging")
    t += r.randint(300, 900)
    w.cloud(t, ip, *k, "ModifySnapshotAttribute", dict(snapshotId="snap-customers", createVolumePermission=dict(add=dict(items=[dict(userId="999900001111")]))), tag="share_snapshot")


def machinespeed(w: World):
    """Fast automated probing -> uploaded program -> shell -> data sent out."""
    r, ip, t = w.r, f"198.51.100.{w.r.randint(2, 250)}", DAY0 + 1.2 * 86400
    words = ["upload", "admin", "api", "backup", "old", "dev", "files", "test"]
    for i in range(r.randint(30, 160)):
        w.web(t + i * .3, ip, f"/{r.choice(words)}/{i}", r.choices([404, 403, 200], [70, 20, 10])[0], 300, tag="probe")
    t += 70
    w.web(t, ip, "/account/upload", 201, 60, "POST", tag="webshell")
    for i in range(4):
        w.web(t + 6 + i * 3, ip, "/uploads/avatar.php", 200, 500, tag="webshell")
    for i, c in enumerate(["id", "uname -a", "crontab -"]):
        w.host(t + 7 + i * 3, "web-1", "process_start", user="www-data", parent="php-fpm", program="sh", cmd=c, tag="shell")
    w.host(t + 20, "web-1", "file_write", user="www-data", path="/var/spool/cron/www-data", tag="cron")
    w.host(t + r.randint(60, 240), "web-1", "net_out", user="www-data", dst_ip=ip, bytes=r.randint(8, 300) * 1_000_000, tag="exfil")


def patient(w: World):
    """HARD: the storefront attack done slowly and with less common calls."""
    r, ip, t = w.r, f"198.51.100.{w.r.randint(2, 250)}", DAY0 + 86400
    meta = "http://169.254.169.254/latest/meta-data/iam/security-credentials/shop-web"
    w.web(t, ip, "/preview?url=" + quote(quote(meta, safe=""), safe=""), 200, 900, tag="ssrf")   # double-encoded
    key = "ASIAEXAMPLESTOLEN"
    for i, a in enumerate(["ListBuckets", "ListUsers", "ListRoles", "DescribeSnapshots", "GetBucketAcl"]):
        w.cloud(t + 1800 + i * 3600, ip, key, ROLE_ARN, a, tag="recon" if i else "role_key_outside")
    t += 8 * 3600
    w.cloud(t, ip, key, ROLE_ARN, "CreateUser", dict(userName="svc-log"), tag="new_admin")
    w.cloud(t + 60, ip, key, ROLE_ARN, "PutUserPolicy", dict(userName="svc-log", policyDocument='{"Action":"*"}'), tag="new_admin")
    w.cloud(t + 90, ip, key, ROLE_ARN, "CreateAccessKey", dict(userName="svc-log"), dict(accessKey=dict(accessKeyId="AKIAEXAMPLENEWADMIN")), tag="new_admin")
    for i in range(150):
        w.cloud(t + 3600 + i * 180, f"198.51.100.{r.randint(2, 250)}", "AKIAEXAMPLENEWADMIN", USER + "svc-log", "GetObject", dict(bucketName="customer-files", key=f"c/{i}"), tag="bulk_read")


def sloppyadmin(w: World):
    """HARD, harmless: a real admin makes an admin user from a hotel, with no ticket."""
    t, m = DAY0 + 2 * 86400, ("AKIAEXAMPLEMIRA", USER + "mira")
    w.cloud(t, "203.0.113.200", *m, "CreateUser", dict(userName="contractor"))
    w.cloud(t + 40, "203.0.113.200", *m, "AttachUserPolicy", dict(userName="contractor", policyArn="arn:aws:iam::aws:policy/AdministratorAccess"))


SCENARIOS = dict(storefront=storefront, nightlogin=nightlogin, machinespeed=machinespeed,
                 quietweek=None, patient=patient, sloppyadmin=sloppyadmin)
HARMLESS = {"quietweek", "sloppyadmin", "traveller", "homeworkers", "traphonest"}


def make(name, seed, folder, answers):
    from .slow import SLOW
    w = World(f"{name}-{seed}")
    background(w, 10 if name in SLOW else 3)
    story = {**SCENARIOS, **SLOW}[name]
    if story:
        story(w)
    w.save(Path(folder), Path(answers), name, name not in HARMLESS)


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("--seed", type=int, default=7)
    a.add_argument("--out", default="data/logs")
    a.add_argument("--answers", default="data/answers")
    o = a.parse_args()
    for n in SCENARIOS:
        make(n, o.seed, o.out, o.answers)
    print("Wrote", ", ".join(SCENARIOS))
