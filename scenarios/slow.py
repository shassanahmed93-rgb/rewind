"""New slow attacks and harmless lookalikes, written before the slow-attack rules were."""
from __future__ import annotations
from urllib.parse import quote
from .generate import DAY0, OFFICE, ROLE_ARN, USER

H = 3600
LOOK = ["ListBuckets", "ListUsers", "ListRoles", "DescribeInstances", "DescribeSnapshots", "GetBucketAcl", "ListKeys", "GetAccountSummary"]


def anyip(r):
    return f"198.51.100.{r.randint(2, 250)}"


def slowkeys(w):
    """Stolen server keys, one look-up every few hours, a new address each time, one of three ways to gain admin."""
    r, t = w.r, DAY0 + 86400
    meta = "http://169.254.169.254/latest/meta-data/iam/security-credentials/shop-web"
    new, n = r.choice(["svc-report", "build-bot", "audit-sync"]), 0

    def act(name, tag, req=None, res=None):          # server keys expire, so steal fresh ones every time
        nonlocal n
        n += 1
        w.web(t - r.randint(60, 1500), anyip(r), "/preview?url=" + quote(meta, safe=""), 200, 900, tag="ssrf")
        w.cloud(t, anyip(r), f"ASIAEXAMPLESLOW{n}", ROLE_ARN, name, req, res, tag=tag)
    act("GetCallerIdentity", "role_key_outside")
    for a in r.sample(LOOK, r.randint(2, 6)):
        t += r.randint(2, 9) * H
        act(a, "recon")
    t += r.randint(3, 20) * H
    act("CreateUser", "new_admin", dict(userName=new))
    t += r.randint(2, 12) * H
    call, req = r.choice([("PutUserPolicy", dict(policyDocument='{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}')),
                          ("AddUserToGroup", dict(groupName="Administrators")),
                          ("AttachUserPolicy", dict(policyArn="arn:aws:iam::aws:policy/AdministratorAccess"))])
    act(call, "new_admin", dict(req, userName=new))
    t += r.randint(1, 9) * H
    act("CreateAccessKey", "new_admin", dict(userName=new), dict(accessKey=dict(accessKeyId="AKIAEXAMPLESLOWNEW")))
    for i in range(r.randint(12, 90)):
        t += r.randint(600, 5400)
        w.cloud(t, anyip(r), "AKIAEXAMPLESLOWNEW", USER + new, "GetObject", dict(bucketName="customer-files", key=f"c/{i}"), tag="bulk_read")


def slowguess(w):
    """One password guess at a time from many addresses over days, then the stored key much later."""
    r, t = w.r, DAY0 + 86400
    for _ in range(r.randint(25, 70)):
        t += r.randint(1200, 6000)
        w.host(t, "jump-1", "login_failed", user=r.choice(["mira", "jon", "ade", "lee"]), src_ip=anyip(r), method="password", tag="spray")
    t += r.randint(1, 6) * H
    w.host(t, "jump-1", "login_ok", user=r.choice(["jon", "ade", "lee"]), src_ip="198.51.100.251", method="password", tag="login")
    t += r.randint(1, 30) * H
    w.host(t, "jump-1", "file_read", user="ade", program=r.choice(["cat", "cp", "python3"]), path="/home/deploy/.aws/credentials", tag="cred_file")
    k = ("AKIAEXAMPLEDEPLOY", USER + "deploy")
    t += r.randint(20, 90) * H
    w.cloud(t, anyip(r), *k, "GetCallerIdentity", tag="user_key_outside")
    t += r.randint(5, 40) * H
    w.cloud(t, anyip(r), *k, "ModifySnapshotAttribute", dict(snapshotId="snap-customers", createVolumePermission=dict(add=dict(items=[dict(userId="999900001111")]))), tag="share_snapshot")


def slowweb(w):
    """Gentle probing, an uploaded program, and data sent out in small pieces."""
    r, t, ip = w.r, DAY0 + 86400, anyip(w.r)
    for i in range(r.randint(40, 90)):
        t += r.randint(120, 900)
        w.web(t, ip, f"/{r.choice(['admin', 'old', 'backup', 'api'])}/{i}", r.choices([404, 403, 200], [70, 15, 15])[0], 300, tag="probe")
    t += 5 * H
    ext = r.choice(["php", "phtml", "php5"])
    w.web(t, ip, "/account/upload", 201, 60, "POST", tag="webshell")
    t += r.randint(2, 20) * H
    w.web(t, ip, f"/uploads/photo.{ext}", 200, 500, tag="webshell")
    w.host(t + 1, "web-1", "process_start", user="www-data", parent="php-fpm", program="sh", cmd="id", tag="shell")
    for _ in range(r.randint(8, 25)):
        t += r.randint(1, 4) * H
        w.host(t, "web-1", "net_out", user="www-data", dst_ip=ip, bytes=r.randint(3, 9) * 1_000_000, tag="exfil")


def unseentheft(w):
    """LIMIT: a stolen laptop key. The theft is in none of the logs, and the thief reads slowly."""
    r, t = w.r, DAY0 + 3 * 86400
    for i in range(r.randint(70, 120)):
        t += r.randint(900, 4000)
        w.cloud(t, anyip(r), "AKIAEXAMPLEMIRA", USER + "mira", "GetObject", dict(bucketName="customer-files", key=f"c/{i}"), tag="bulk_read")


def traveller(w):
    """Harmless: a real person works from a hotel for days and opens a lot of files."""
    r, t = w.r, DAY0 + 3 * 86400
    for a in r.sample(LOOK, 6):
        t += r.randint(300, 5000)
        w.cloud(t, "203.0.113.200", "AKIAEXAMPLEMIRA", USER + "mira", a)
    for i in range(r.randint(30, 110)):
        t += r.randint(200, 2500)
        w.cloud(t, "203.0.113.200", "AKIAEXAMPLEMIRA", USER + "mira", "GetObject", dict(bucketName="customer-files", key=f"c/{i}"))


def homeworkers(w):
    """Harmless: staff at home mistype passwords, then get in."""
    r = w.r
    for d in range(1, 9):
        for n, u in enumerate(["mira", "jon", "ade", "lee"]):
            t, ip = DAY0 + d * 86400 + 8 * H + r.random() * 8 * H, f"203.0.113.{210 + n}"
            for i in range(r.randint(0, 3)):
                w.host(t + i * 15, "jump-1", "login_failed", user=u, src_ip=ip, method="password")
            w.host(t + 60, "jump-1", "login_ok", user=u, src_ip=ip, method="password")


def trapkey(w):
    """A stolen laptop held a real key and a fake one. The thief tries both, then reads slowly."""
    r, t, ip = w.r, DAY0 + 3 * 86400, anyip(w.r)
    w.cloud(t, ip, "AKIAEXAMPLEDECOY", USER + "backup-old", "GetCallerIdentity", error="AccessDenied", tag="trap")
    t += r.randint(30, 900)
    w.cloud(t, ip, "AKIAEXAMPLEMIRA", USER + "mira", "GetCallerIdentity", tag="user_key_outside")
    t += r.randint(1, 5) * H
    for i in range(r.randint(20, 100)):
        t += r.randint(900, 4000)
        w.cloud(t, anyip(r), "AKIAEXAMPLEMIRA", USER + "mira", "GetObject", dict(bucketName="customer-files", key=f"c/{i}"), tag="bulk_read")


def trapfile(w):
    """The unseen theft again, but the thief also opens the fake password file."""
    unseentheft(w)
    rows = [x for x in w.rows["cloudtrail.jsonl"] if x[2] == "bulk_read"]
    t = rows[w.r.randint(5, len(rows) - 5)][0] + 60
    w.cloud(t, anyip(w.r), "AKIAEXAMPLEMIRA", USER + "mira", "GetObject", dict(bucketName="customer-files", key="admin-passwords-old.xlsx"), tag="trap_file")


def traphonest(w):
    """Harmless: the backup job copies the fake file, a colleague in the office opens it, another works from a hotel."""
    traveller(w)
    f = dict(bucketName="customer-files", key="admin-passwords-old.xlsx")
    for d in range(10):
        w.cloud(DAY0 + d * 86400 + 3 * H, OFFICE, "AKIAEXAMPLEBACKUP", USER + "backup", "GetObject", f)
    w.cloud(DAY0 + 4 * 86400 + 11 * H, OFFICE, "AKIAEXAMPLEJON", USER + "jon", "GetObject", f)


def crowded(w):
    """The slow password attack hidden among staff at home and a colleague working from a hotel."""
    homeworkers(w)
    traveller(w)
    slowguess(w)


SLOW = dict(trapkey=trapkey, trapfile=trapfile, traphonest=traphonest, crowded=crowded, slowkeys=slowkeys, slowguess=slowguess, slowweb=slowweb, unseentheft=unseentheft, traveller=traveller, homeworkers=homeworkers)
