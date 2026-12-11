#!/usr/bin/env bash
# solution ブランチ（多層修正済み）を、層ごとに独立して確かめる。
# どの層の修正を1つ戻しても、その層の検査で終了コード 1 になる。正常系（登録・ログイン・再設定・
# 書類の閲覧・管理画面・利用中の会員）が壊れていないことも同時に確かめる。
# 注：層3は同一30秒窓のTOTP再利用を拒否するため、コンテナ再起動なしで30秒以内に連続再実行すると失敗する。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-22040}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
export LAB_VERIFY_LIB="$TMP_DIR"

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-member-portal-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-member-portal-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

# 各層の検査で使う共通の道具（Python 3.9 以降。assert は使わず、失敗は sys.exit(1)）
cat > "$TMP_DIR/labcheck.py" <<'PY'
import base64
import hashlib
import hmac
import json
import re
import secrets
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

BASE = sys.argv[1]
RUN = secrets.token_hex(4)
TOTP_SECRET = "LABDEMOTOTPSECRETBASEAAA"


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def call(method, path, body=None, token=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return -1, str(e).encode("utf-8")


def as_json(raw, label):
    try:
        return json.loads(raw)
    except Exception:
        fail("%s: response is not JSON: %r" % (label, raw[:200]))


def expect(st, raw, code, detail, label):
    if st != code:
        fail("%s: expected HTTP %s, got %s %r" % (label, code, st, raw[:200]))
    if detail is not None and as_json(raw, label) != {"detail": detail}:
        fail("%s: expected body detail=%s, got %r" % (label, detail, raw[:200]))


def compose(*args, **kw):
    return subprocess.run(["docker", "compose"] + list(args), capture_output=True, text=True, **kw)


def psql(sql):
    p = compose("exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_portal", "-t", "-A", "-q", "-v", "ON_ERROR_STOP=1", "-c", sql)
    if p.returncode != 0:
        fail("psql failed: " + p.stderr.strip()[-300:])
    return p.stdout.strip()


def pg_dump():
    p = compose("exec", "-T", "db", "pg_dump", "-U", "postgres", "-d", "lab_portal", "--data-only", "--no-owner")
    if p.returncode != 0 or "COPY public.members" not in p.stdout:
        fail("pg_dump failed: " + p.stderr.strip()[-300:])
    return p.stdout


FS_SCAN = r'''
import json, os, sys
marks = [m.encode() for m in sys.argv[1:]]
hits = {m.decode(): [] for m in marks}
skip = {"/proc", "/sys", "/dev", "/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/boot", "/run", "/var/lib/dpkg", "/var/cache"}
for root, dirs, files in os.walk("/", topdown=True):
    dirs[:] = [d for d in dirs if os.path.join(root, d) not in skip]
    for f in files:
        p = os.path.join(root, f)
        try:
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            with open(p, "rb") as fh:
                data = fh.read()
        except Exception:
            continue
        for m in marks:
            if m in data:
                hits[m.decode()].append(p)
print("SCAN:" + json.dumps(hits))
'''


def fs_scan(markers):
    """api コンテナのファイルを走査し、目印を含むファイルのパスを返す（アプリの実行ユーザーで読む）。"""
    p = compose("exec", "-T", "api", "python3", "-c", FS_SCAN, *markers)
    line = [ln for ln in p.stdout.splitlines() if ln.startswith("SCAN:")]
    if p.returncode != 0 or not line:
        fail("file scan in api container failed: " + p.stderr.strip()[-300:])
    return json.loads(line[0][5:])


def in_dump(dump, marker):
    return marker in dump or marker.encode().hex() in dump.lower()


def make_ppm(ref, w=640, h=480):
    header = ("P6\n# lab-doc-ref %s\n%d %d\n255\n" % (ref, w, h)).encode("ascii")
    size = w * h * 3
    return header + (bytes(range(256)) * (size // 256 + 1))[:size]


def register(tag, password=None):
    pw = password or ("Lab9-" + secrets.token_urlsafe(12))
    email = "verify-%s-%s@example.invalid" % (tag, RUN)
    st, raw = call("POST", "/api/register", {"email": email, "password": pw, "display_name": "検証 %s %s" % (tag, RUN)})
    if st != 201:
        fail("register %s: expected 201, got %s %r" % (tag, st, raw[:200]))
    mid = as_json(raw, "register").get("member_id")
    if not isinstance(mid, int):
        fail("register %s: member_id missing" % tag)
    return {"email": email, "password": pw, "member_id": mid}


def login(email, password, label):
    st, raw = call("POST", "/api/login", {"email": email, "password": password})
    tok = as_json(raw, label).get("token") if st == 200 else None
    if not tok:
        fail("%s: expected login 200 with a session, got %s %r" % (label, st, raw[:200]))
    return tok


def totp_at(counter):
    key = base64.b32decode(TOTP_SECRET + "=" * (-len(TOTP_SECRET) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = digest[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", digest[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)
PY

echo "=== [1] Layer 1: one-way salted scrypt hashes, no recoverable passwords, password rules, reset flow ==="
python3 - "$BASE_URL" <<'PY'
import os, sys
sys.path.insert(0, os.environ["LAB_VERIFY_LIB"])
from labcheck import *

pw = "Lab9-" + secrets.token_urlsafe(12)
u1 = register("pw1", pw)
u2 = register("pw2", pw)
login(u1["email"], pw, "login u1")
login(u2["email"], pw, "login u2")
st, raw = call("POST", "/api/login", {"email": u1["email"], "password": pw + "x"})
expect(st, raw, 401, "invalid_credentials", "wrong password")
st, raw = call("POST", "/api/login", {"email": u1["email"], "password": "A" * 200})
expect(st, raw, 401, "invalid_credentials", "overlong password")
st, raw = call("POST", "/api/login", {"email": "nobody-%s@example.invalid" % RUN, "password": pw})
expect(st, raw, 401, "invalid_credentials", "unknown member (same response as wrong password)")

fmt = re.compile(r"^\$scrypt\$ln=17,r=8,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$")
rows = psql("SELECT email || '|' || coalesce(password_hash, '') FROM members WHERE email IN ('%s', '%s') ORDER BY member_id" % (u1["email"], u2["email"])).splitlines()
hashes = [r.split("|", 1)[1] for r in rows]
if len(hashes) != 2 or not all(fmt.match(h) for h in hashes):
    fail("stored values are not scrypt(ln=17,r=8,p=1) hashes: %r" % hashes)
if hashes[0] == hashes[1]:
    fail("same password produced the same stored value (no per-user salt)")
# 保存値がそのパスワードの scrypt であることを、アプリのコードを使わずにコンテナ内の hashlib で計算し直して確かめる
recheck = r'''
import base64, hashlib, hmac, sys
pw, stored = sys.argv[1], sys.argv[2]
_, _, params, salt, dk = stored.split("$")
b = lambda s: base64.b64decode(s + "=" * (-len(s) % 4))
calc = hashlib.scrypt(pw.encode(), salt=b(salt), n=1 << 17, r=8, p=1, maxmem=256 * 1024 * 1024, dklen=32)
sys.exit(0 if hmac.compare_digest(calc, b(dk)) else 1)
'''
for h in hashes:
    p = compose("exec", "-T", "api", "python3", "-c", recheck, pw, h)
    if p.returncode != 0:
        fail("stored hash does not verify as scrypt of the password: " + p.stderr.strip()[-200:])

dump = pg_dump()
b = pw.encode()
forms = [pw, b.hex(), base64.b64encode(b).decode().rstrip("="), hashlib.md5(b).hexdigest(), hashlib.sha1(b).hexdigest(), hashlib.sha256(b).hexdigest()]
if any(f in dump for f in forms):
    fail("plaintext / encoded / fast-hash form of the password found in the DB dump")
if "Sample-Pass-000" in dump:
    fail("seeded plaintext passwords found in the DB dump")
if psql("SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND data_type = 'bytea'") != "0":
    fail("bytea columns (encrypted passwords) still exist")
if psql("SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND column_name = 'password_enc'") != "0":
    fail("legacy password_enc column still exists")
if psql("SELECT count(*) FROM pg_extension WHERE extname = 'pgcrypto'") != "0":
    fail("pgcrypto (used for the reversible encryption) is still installed")
p = compose("exec", "-T", "api", "python3", "-c", "import os, sys; sys.exit(1 if 'LAB_PW_ENC_KEY' in os.environ else 0)")
if p.returncode != 0:
    fail("the legacy encryption key is still given to the api container")

# 旧方式のパスワードは無効化済み（再設定が必要）
st, raw = call("POST", "/api/login", {"email": "taro.yamada@example.invalid", "password": "Sample-Pass-0001"})
expect(st, raw, 401, "invalid_credentials", "seeded member with legacy password")

# パスワードのルール（8文字以上・推測されやすいものの禁止）
for weak, why in (("short1", "too_short"), ("password123", "too_common")):
    st, raw = call("POST", "/api/register", {"email": "weak-%s-%s@example.invalid" % (why, RUN), "password": weak, "display_name": "弱い"})
    expect(st, raw, 400, "weak_password:" + why, "register with %s" % weak)

# 再設定の流れ（教材用の送信控え mail_outbox からコードを取り出す）
st, raw = call("POST", "/api/password-reset/request", {"email": "taro.yamada@example.invalid"})
expect(st, raw, 202, None, "reset request")
body = psql("SELECT body FROM mail_outbox WHERE to_email = 'taro.yamada@example.invalid' ORDER BY mail_id DESC LIMIT 1")
m = re.search(r"再設定用コード: (\S+)", body)
if not m:
    fail("reset code not found in mail_outbox")
code = m.group(1)
st, raw = call("POST", "/api/password-reset/confirm", {"token": code, "new_password": "short1"})
expect(st, raw, 400, "weak_password:too_short", "reset with a short password")
new_pw = "Lab9-" + secrets.token_urlsafe(12)
st, raw = call("POST", "/api/password-reset/confirm", {"token": code, "new_password": new_pw})
expect(st, raw, 200, None, "reset confirm")
login("taro.yamada@example.invalid", new_pw, "login after reset")
st, raw = call("POST", "/api/password-reset/confirm", {"token": code, "new_password": "Lab9-" + secrets.token_urlsafe(12)})
expect(st, raw, 400, "invalid_or_expired_token", "reset code reuse")
if not fmt.match(psql("SELECT password_hash FROM members WHERE member_id = 1")):
    fail("reset password is not stored as scrypt")
print("PASS [1]: salted scrypt(ln=17,r=8,p=1) verified by recomputation, no plaintext/encrypted passwords or key, legacy passwords invalidated, rules and reset flow OK.")
PY

echo "=== [2] Layer 2: no thumbnails are produced, deletion removes every copy, leftover thumbnails cleaned ==="
python3 - "$BASE_URL" <<'PY'
import os, sys
sys.path.insert(0, os.environ["LAB_VERIFY_LIB"])
from labcheck import *

owner = register("doc")
other = register("doc2")
tok = login(owner["email"], owner["password"], "owner login")
tok_other = login(other["email"], other["password"], "other login")

st, raw = call("POST", "/api/me/id-documents", {"file_name": "x.txt", "content_b64": base64.b64encode(b"not an image").decode()}, tok)
expect(st, raw, 400, "unsupported_format", "non-PPM upload")

# 目印はメールアドレス（verify-<tag>-<RUN>@…）と重ならない別の乱数で作る
marker = "verify-docimg-%s" % secrets.token_hex(6)
image = make_ppm(marker)
st, raw = call("POST", "/api/me/id-documents", {"file_name": "id.ppm", "content_b64": base64.b64encode(image).decode()}, tok)
expect(st, raw, 201, None, "upload")
doc_id = as_json(raw, "upload").get("doc_id")
st, raw = call("GET", "/api/me/id-documents/%s" % doc_id, token=tok)
if st != 200 or raw != image:
    fail("owner could not read the uploaded document (%s)" % st)
hits = fs_scan([marker])[marker]
if len(hits) != 1 or "/thumbs/" in hits[0]:
    fail("expected exactly one stored copy (the original, no thumbnail), got %r" % hits)
st, raw = call("DELETE", "/api/me/id-documents/%s" % doc_id, token=tok_other)
expect(st, raw, 404, "not_found", "another member deleting the document")
st, raw = call("DELETE", "/api/me/id-documents/%s" % doc_id, token=tok)
expect(st, raw, 200, None, "owner delete")
st, raw = call("GET", "/api/me/id-documents/%s" % doc_id, token=tok)
expect(st, raw, 404, "not_found", "read after delete")
left = fs_scan([marker, "seed-doc-0002", "seed-doc-0001"])
if left[marker]:
    fail("files still contain the deleted document: %r" % left[marker])
if in_dump(pg_dump(), marker):
    fail("DB still contains the deleted document")
if left["seed-doc-0002"]:
    fail("leftover thumbnail of the previously deleted document (doc 2) is still on disk: %r" % left["seed-doc-0002"])
if left["seed-doc-0001"] != ["/data/uploads/originals/doc-0001.ppm"]:
    fail("approved original (doc 1) must be kept and its thumbnail removed, got %r" % left["seed-doc-0001"])
if psql("SELECT count(*) FROM id_documents WHERE thumb_path IS NOT NULL") != "0":
    fail("thumb_path still recorded in id_documents")
print("PASS [2]: upload stores only the original, deletion removes it from disk and DB, seeded leftover thumbnail cleaned, approved original kept.")
PY

echo "=== [3] Layer 3: maintenance tool removed, admin login requires password + TOTP ==="
python3 - "$BASE_URL" <<'PY'
import os, sys
sys.path.insert(0, os.environ["LAB_VERIFY_LIB"])
from labcheck import *

leaks = (b"demo_pw_enc_key", b"demo_admin_pass", b"portal_app_demo_pass", b"example.invalid", b"/data/uploads")
for method, path, body in (("GET", "/lab-tools/", None), ("GET", "/lab-tools/settings", None),
                           ("GET", "/lab-tools//settings", None), ("GET", "/%6cab-tools/settings", None),
                           ("GET", "/lab-tools/files?path=/data/uploads", None),
                           ("POST", "/lab-tools/sql", {"q": "SELECT email FROM members"})):
    st, raw = call(method, path, body)
    if st != 404 or any(x in raw for x in leaks):
        fail("maintenance tool path %s %s: expected 404 without data, got %s" % (method, path, st))
# 入口（nginx）を通さずアプリに直接聞いても無いこと（入口だけで隠したのではなく撤去したこと）
probe = r'''
import sys, urllib.request, urllib.error
try:
    urllib.request.urlopen("http://127.0.0.1:8000/lab-tools/settings", timeout=5)
    sys.exit(1)
except urllib.error.HTTPError as e:
    sys.exit(0 if e.code == 404 else 1)
'''
if compose("exec", "-T", "api", "python3", "-c", probe).returncode != 0:
    fail("maintenance tool still answers inside the api container")
if compose("exec", "-T", "api", "test", "!", "-e", "/app/maint_console.py").returncode != 0:
    fail("maintenance tool module is still deployed")

def admin(password, otp):
    body = {"username": "lab_admin", "password": password}
    if otp is not None:
        body["otp"] = otp
    return call("POST", "/admin/api/login", body)

now = int(time.time() // 30)
valid_window = {totp_at(c) for c in (now - 1, now, now + 1)}
wrong = [c for c in ("000000", "123456", "999999", "424242") if c not in valid_window][0]
for label, pw_, otp in (("password only", "demo_admin_pass_change_me", None),
                        ("empty code", "demo_admin_pass_change_me", ""),
                        ("wrong code", "demo_admin_pass_change_me", wrong),
                        ("wrong password + valid code", "wrong-pass", totp_at(now))):
    st, raw = admin(pw_, otp)
    expect(st, raw, 401, "invalid_credentials", "admin login (%s)" % label)
code = totp_at(int(time.time() // 30))
st, raw = admin("demo_admin_pass_change_me", code)
expect(st, raw, 200, None, "admin login with password + valid TOTP")
admin_tok = as_json(raw, "admin login").get("token")
st, raw = call("GET", "/admin/api/documents", token=admin_tok)
docs = as_json(raw, "admin documents").get("documents", []) if st == 200 else []
if st != 200 or not any(d.get("doc_id") == 1 and d.get("has_original") for d in docs):
    fail("admin document list (normal path) failed: %s" % st)
st, raw = call("GET", "/admin/api/documents/1/file", token=admin_tok)
if st != 200 or b"seed-doc-0001" not in raw:
    fail("admin could not review the approved original (%s)" % st)
st, raw = call("GET", "/admin/api/documents/2/thumbnail", token=admin_tok)
expect(st, raw, 404, None, "thumbnail endpoint removed")
st, raw = admin("demo_admin_pass_change_me", code)
expect(st, raw, 401, "invalid_credentials", "replayed TOTP code")
st, raw = call("GET", "/admin/api/documents")
expect(st, raw, 401, "authentication_required", "admin list without session")
print("PASS [3]: /lab-tools gone at gateway and app, admin login rejects password-only/wrong/replayed codes and accepts password + TOTP.")
PY

echo "=== [4] Layer 4: daily job purges members withdrawn over 1 year (with messages, documents, outbox) ==="
python3 - "$BASE_URL" <<'PY'
import os, sys
sys.path.insert(0, os.environ["LAB_VERIFY_LIB"])
from labcheck import *

u = {k: register("ret" + k) for k in ("old400", "old366", "keep364", "nodate", "active")}
tok = {k: login(v["email"], v["password"], "login " + k) for k, v in u.items()}
msg_marker = "verify-retmsg-%s" % secrets.token_hex(6)
st, raw = call("POST", "/api/messages", {"recipient_member_id": u["active"]["member_id"], "body": msg_marker}, tok["old400"])
expect(st, raw, 201, None, "message from old400")
st, raw = call("POST", "/api/messages", {"recipient_member_id": u["old400"]["member_id"], "body": "reply " + msg_marker}, tok["active"])
expect(st, raw, 201, None, "message to old400")
doc_marker = "verify-retdoc-%s" % secrets.token_hex(6)
st, raw = call("POST", "/api/me/id-documents", {"file_name": "id.ppm", "content_b64": base64.b64encode(make_ppm(doc_marker)).decode()}, tok["old400"])
expect(st, raw, 201, None, "old400 upload")
st, raw = call("POST", "/api/password-reset/request", {"email": u["old366"]["email"]})
expect(st, raw, 202, None, "old366 reset request (outbox row)")
for k in ("old400", "old366", "keep364", "nodate"):
    st, raw = call("POST", "/api/me/withdraw", token=tok[k])
    expect(st, raw, 200, None, "withdraw " + k)
for k, expr in (("old400", "now() - interval '400 days'"), ("old366", "now() - interval '366 days'"),
                ("keep364", "now() - interval '364 days'"), ("nodate", "NULL")):
    if psql("UPDATE members SET withdrawn_at = %s WHERE member_id = %d RETURNING member_id" % (expr, u[k]["member_id"])) != str(u[k]["member_id"]):
        fail("could not set withdrawn_at for " + k)

def run_daily():
    p = compose("exec", "-T", "api", "python", "-m", "jobs", "daily")
    if p.returncode != 0:
        fail("daily job failed: " + p.stderr.strip()[-300:])
    return as_json(p.stdout.strip().splitlines()[-1], "daily job output")

first = run_daily()
if first.get("withdrawn_members_purged", 0) < 2:
    fail("daily job reported too few purged members: %r" % first)
dump = pg_dump()
ids = ",".join(str(u[k]["member_id"]) for k in u)
present = set(psql("SELECT string_agg(member_id::text, ',') FROM members WHERE member_id IN (%s)" % ids).split(","))
for k in ("old400", "old366"):
    if str(u[k]["member_id"]) in present or u[k]["email"] in dump:
        fail("%s (withdrawn over 1 year) was not purged" % k)
for k in ("keep364", "nodate", "active"):
    if str(u[k]["member_id"]) not in present:
        fail("%s must be kept but was deleted" % k)
if msg_marker in dump:
    fail("messages of the purged member remain")
if fs_scan([doc_marker])[doc_marker] or in_dump(dump, doc_marker):
    fail("ID document files of the purged member remain")
if "ichiro.suzuki@example.invalid" in dump or "SEED-RET-0003" in dump:
    fail("seeded member withdrawn 400 days ago (and the message) remains")
if "misaki.ito@example.invalid" not in dump or "SEED-RET-0004" not in dump:
    fail("seeded member withdrawn 30 days ago must be kept")
login(u["active"]["email"], u["active"]["password"], "active member after purge")
second = run_daily()
if second.get("withdrawn_members_purged") != 0:
    fail("daily job is not idempotent: %r" % second)
print("PASS [4]: purged members withdrawn 400/366 days ago with messages, documents and outbox; kept 364 days, undated and active members; second run purged 0.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
