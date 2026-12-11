"""教材用の会員制ポータル（架空データ・ローカル専用）。solution：多層修正済み。"""
import base64
import contextlib
import hashlib
import hmac
import os
import secrets
import struct
import threading
import time

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel

import docstore
import passwords
import ppm

SERVICE = "jusnity-member-portal-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
ADMIN_USER = os.environ.get("LAB_ADMIN_USER", "lab_admin")
ADMIN_PASSWORD = os.environ.get("LAB_ADMIN_PASSWORD", "")
ADMIN_TOTP_SECRET = os.environ.get("LAB_ADMIN_TOTP_SECRET", "")
MAX_UPLOAD_BYTES = 4 * 1024 * 1024


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


@contextlib.asynccontextmanager
async def lifespan(_app):
    # 以前の版が残した縮小画像（派生物）を起動時に片付ける
    with db() as conn:
        docstore.purge_orphan_derivatives(conn)
    yield


# 層3：保守用ツール（/lab-tools）は撤去した。API の自動ドキュメントも出さない
# 教材用の単一ワーカー構成のため、管理者セッションと TOTP リプレイ防止状態はプロセス内メモリで保持する
app = FastAPI(title="lab member portal", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
ADMIN_SESSIONS: dict[str, float] = {}
_ADMIN_SESSIONS_LOCK = threading.Lock()
_TOTP_LOCK = threading.Lock()
_TOTP_LAST_COUNTER = -1


class RegisterIn(BaseModel):
    email: str
    password: str
    display_name: str
    prefecture: str | None = None


class LoginIn(BaseModel):
    email: str
    password: str


class ResetRequestIn(BaseModel):
    email: str


class ResetConfirmIn(BaseModel):
    token: str
    new_password: str


class MessageIn(BaseModel):
    recipient_member_id: int
    body: str


class DocumentIn(BaseModel):
    file_name: str
    content_b64: str


class AdminLoginIn(BaseModel):
    username: str
    password: str
    otp: str | None = None


def bearer(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "authentication_required")
    return authorization[7:].strip()


def current_member(authorization: str | None) -> int:
    token = bearer(authorization)
    with db() as conn:
        row = conn.execute(
            "SELECT m.member_id FROM sessions s JOIN members m ON m.member_id = s.member_id "
            "WHERE s.token = %s AND s.expires_at > now() AND m.status = 'active'",
            (token,),
        ).fetchone()
    if not row:
        raise HTTPException(401, "authentication_required")
    return row[0]


def issue_session(conn, member_id: int) -> str:
    token = secrets.token_urlsafe(24)
    conn.execute(
        "INSERT INTO sessions (token, member_id, expires_at) VALUES (%s, %s, now() + interval '1 day')",
        (token, member_id),
    )
    return token


def same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


@app.get("/ready")
def ready():
    with db() as conn:
        conn.execute("SELECT 1").fetchone()
    return {"service": SERVICE, "variant": VARIANT}


# ---- 層1：会員登録・ログイン・パスワード再設定（一方向ハッシュ） ----

@app.post("/api/register", status_code=201)
def register(body: RegisterIn):
    email = body.email.strip().lower()
    if "@" not in email or not body.display_name.strip():
        raise HTTPException(400, "invalid_input")
    problem = passwords.password_problem(body.password, email)
    if problem:
        raise HTTPException(400, f"weak_password:{problem}")
    try:
        with db() as conn:
            member_id = conn.execute(
                "INSERT INTO members (email, display_name, prefecture, password_hash) "
                "VALUES (%s, %s, %s, %s) RETURNING member_id",
                (email, body.display_name.strip()[:40], body.prefecture, passwords.hash_password(body.password)),
            ).fetchone()[0]
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "email_already_registered") from None
    return {"member_id": member_id}


@app.post("/api/login")
def login(body: LoginIn):
    if len(body.password) > passwords.MAX_PASSWORD_LENGTH:
        passwords.burn_time("overlong-password")
        raise HTTPException(401, "invalid_credentials")
    with db() as conn:
        row = conn.execute(
            "SELECT member_id, password_hash FROM members WHERE email = %s AND status = 'active'",
            (body.email.strip().lower(),),
        ).fetchone()
        if not row or not row[1]:
            # 会員がいない・パスワード無効化済み（再設定が必要）でも同じだけ計算して同じ応答を返す
            passwords.burn_time(body.password)
            raise HTTPException(401, "invalid_credentials")
        if not passwords.verify_password(body.password, row[1]):
            raise HTTPException(401, "invalid_credentials")
        return {"token": issue_session(conn, row[0])}


@app.post("/api/password-reset/request", status_code=202)
def reset_request(body: ResetRequestIn):
    email = body.email.strip().lower()
    with db() as conn:
        row = conn.execute("SELECT member_id FROM members WHERE email = %s AND status = 'active'", (email,)).fetchone()
        if row:
            token = secrets.token_urlsafe(24)
            conn.execute(
                "INSERT INTO password_resets (token_sha256, member_id, expires_at) VALUES (%s, %s, now() + interval '30 minutes')",
                (hashlib.sha256(token.encode()).hexdigest(), row[0]),
            )
            conn.execute(
                "INSERT INTO mail_outbox (to_email, subject, body) VALUES (%s, %s, %s)",
                (email, "パスワード再設定のご案内（教材）", f"再設定用コード: {token}"),
            )
    return {"accepted": True}


@app.post("/api/password-reset/confirm")
def reset_confirm(body: ResetConfirmIn):
    with db() as conn:
        with conn.transaction():
            row = conn.execute(
                "UPDATE password_resets r SET used_at = now() FROM members m "
                "WHERE r.token_sha256 = %s AND r.used_at IS NULL AND r.expires_at > now() "
                "AND m.member_id = r.member_id AND m.status = 'active' RETURNING r.member_id, m.email",
                (hashlib.sha256(body.token.encode()).hexdigest(),),
            ).fetchone()
            if not row:
                raise HTTPException(400, "invalid_or_expired_token")
            problem = passwords.password_problem(body.new_password, row[1])
            if problem:
                raise HTTPException(400, f"weak_password:{problem}")
            conn.execute(
                "UPDATE members SET password_hash = %s WHERE member_id = %s",
                (passwords.hash_password(body.new_password), row[0]),
            )
            conn.execute("DELETE FROM sessions WHERE member_id = %s", (row[0],))
    return {"reset": True}


# ---- 会員の情報・退会・メッセージ ----

@app.get("/api/me")
def me(authorization: str | None = Header(default=None)):
    member_id = current_member(authorization)
    with db() as conn:
        r = conn.execute(
            "SELECT member_id, email, display_name, prefecture FROM members WHERE member_id = %s", (member_id,)
        ).fetchone()
    return {"member_id": r[0], "email": r[1], "display_name": r[2], "prefecture": r[3]}


@app.post("/api/me/withdraw")
def withdraw(authorization: str | None = Header(default=None)):
    member_id = current_member(authorization)
    with db() as conn:
        conn.execute("UPDATE members SET status = 'withdrawn', withdrawn_at = now() WHERE member_id = %s", (member_id,))
        conn.execute("DELETE FROM sessions WHERE member_id = %s", (member_id,))
    return {"withdrawn": True}


@app.post("/api/messages", status_code=201)
def send_message(body: MessageIn, authorization: str | None = Header(default=None)):
    member_id = current_member(authorization)
    if not body.body.strip() or len(body.body) > 2000:
        raise HTTPException(400, "invalid_input")
    with db() as conn:
        ok = conn.execute(
            "SELECT 1 FROM members WHERE member_id = %s AND status = 'active'", (body.recipient_member_id,)
        ).fetchone()
        if not ok or body.recipient_member_id == member_id:
            raise HTTPException(400, "invalid_recipient")
        message_id = conn.execute(
            "INSERT INTO messages (sender_id, recipient_id, body) VALUES (%s, %s, %s) RETURNING message_id",
            (member_id, body.recipient_member_id, body.body),
        ).fetchone()[0]
    return {"message_id": message_id}


@app.get("/api/messages")
def list_messages(authorization: str | None = Header(default=None)):
    member_id = current_member(authorization)
    with db() as conn:
        rows = conn.execute(
            "SELECT message_id, sender_id, recipient_id, body FROM messages "
            "WHERE sender_id = %s OR recipient_id = %s ORDER BY message_id",
            (member_id, member_id),
        ).fetchall()
    return {"messages": [{"message_id": r[0], "sender_id": r[1], "recipient_id": r[2], "body": r[3]} for r in rows]}


# ---- 層2：本人確認書類（縮小画像を作らない・削除は派生物まで） ----

@app.post("/api/me/id-documents", status_code=201)
def upload_document(body: DocumentIn, authorization: str | None = Header(default=None)):
    member_id = current_member(authorization)
    try:
        data = base64.b64decode(body.content_b64, validate=True)
    except ValueError:
        raise HTTPException(400, "invalid_content") from None
    if not data or len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(400, "invalid_content")
    try:
        ppm.parse(data)
    except ValueError:
        raise HTTPException(400, "unsupported_format") from None
    with db() as conn:
        doc_id = conn.execute(
            "INSERT INTO id_documents (member_id, file_name, status) VALUES (%s, %s, 'pending') RETURNING doc_id",
            (member_id, body.file_name[:100]),
        ).fetchone()[0]
        original = docstore.original_path(doc_id)
        original.parent.mkdir(parents=True, exist_ok=True)
        original.write_bytes(data)
        conn.execute("UPDATE id_documents SET original_path = %s WHERE doc_id = %s", (str(original), doc_id))
    return {"doc_id": doc_id, "status": "pending"}


@app.get("/api/me/id-documents")
def list_documents(authorization: str | None = Header(default=None)):
    member_id = current_member(authorization)
    with db() as conn:
        rows = conn.execute(
            "SELECT doc_id, file_name, status FROM id_documents WHERE member_id = %s AND status <> 'deleted' ORDER BY doc_id",
            (member_id,),
        ).fetchall()
    return {"documents": [{"doc_id": r[0], "file_name": r[1], "status": r[2]} for r in rows]}


@app.get("/api/me/id-documents/{doc_id}")
def get_document(doc_id: int, authorization: str | None = Header(default=None)):
    member_id = current_member(authorization)
    with db() as conn:
        row = conn.execute(
            "SELECT original_path FROM id_documents WHERE doc_id = %s AND member_id = %s AND status <> 'deleted'",
            (doc_id, member_id),
        ).fetchone()
    file_path = docstore.safe_existing_file(row[0]) if row else None
    if not file_path:
        raise HTTPException(404, "not_found")
    return Response(file_path.read_bytes(), media_type="application/octet-stream",
                    headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


@app.delete("/api/me/id-documents/{doc_id}")
def delete_document(doc_id: int, authorization: str | None = Header(default=None)):
    member_id = current_member(authorization)
    with db() as conn:
        row = conn.execute(
            "SELECT original_path, thumb_path FROM id_documents WHERE doc_id = %s AND member_id = %s AND status <> 'deleted'",
            (doc_id, member_id),
        ).fetchone()
        if not row:
            raise HTTPException(404, "not_found")
        docstore.remove_document_files(doc_id, row[0], row[1])
        conn.execute(
            "UPDATE id_documents SET status = 'deleted', deleted_at = now(), original_path = NULL, thumb_path = NULL "
            "WHERE doc_id = %s",
            (doc_id,),
        )
    return {"deleted": True}


# ---- 層3：管理画面（パスワード＋TOTP の追加認証） ----

def totp_at(secret_b32: str, counter: int) -> str:
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def check_admin_otp(otp: str | None) -> bool:
    """RFC 6238（30秒・6桁）。前後1区間まで許し、一度使ったコード（区間）は再利用できない。"""
    global _TOTP_LAST_COUNTER
    if not ADMIN_TOTP_SECRET or not otp or len(otp) != 6 or not otp.isdigit():
        return False
    now = int(time.time() // 30)
    with _TOTP_LOCK:
        for counter in (now - 1, now, now + 1):
            if counter > _TOTP_LAST_COUNTER and same(totp_at(ADMIN_TOTP_SECRET, counter), otp):
                _TOTP_LAST_COUNTER = counter
                return True
    return False


def _prune_admin_sessions(now: float) -> None:
    expired = [k for k, exp in ADMIN_SESSIONS.items() if exp < now]
    for k in expired:
        ADMIN_SESSIONS.pop(k, None)


def require_admin(authorization: str | None) -> None:
    token = bearer(authorization)
    now = time.time()
    with _ADMIN_SESSIONS_LOCK:
        _prune_admin_sessions(now)
        expires = ADMIN_SESSIONS.get(token)
    if not expires or expires < now:
        raise HTTPException(401, "authentication_required")


@app.post("/admin/api/login")
def admin_login(body: AdminLoginIn):
    password_ok = bool(ADMIN_PASSWORD) and same(body.username, ADMIN_USER) and same(body.password, ADMIN_PASSWORD)
    # パスワードが正しくても、追加認証（TOTP）が通らなければログインさせない
    if not password_ok or not check_admin_otp(body.otp):
        raise HTTPException(401, "invalid_credentials")
    token = secrets.token_urlsafe(24)
    now = time.time()
    with _ADMIN_SESSIONS_LOCK:
        _prune_admin_sessions(now)
        ADMIN_SESSIONS[token] = now + 1800
    return {"token": token}


@app.get("/admin/api/documents")
def admin_documents(authorization: str | None = Header(default=None)):
    require_admin(authorization)
    with db() as conn:
        rows = conn.execute(
            "SELECT d.doc_id, d.member_id, m.display_name, d.status, d.original_path IS NOT NULL "
            "FROM id_documents d JOIN members m USING (member_id) ORDER BY d.doc_id"
        ).fetchall()
    return {"documents": [
        {"doc_id": r[0], "member_id": r[1], "display_name": r[2], "status": r[3], "has_original": r[4]}
        for r in rows
    ]}


@app.get("/admin/api/documents/{doc_id}/file")
def admin_document_file(doc_id: int, authorization: str | None = Header(default=None)):
    require_admin(authorization)
    with db() as conn:
        row = conn.execute(
            "SELECT original_path FROM id_documents WHERE doc_id = %s AND status <> 'deleted'", (doc_id,)
        ).fetchone()
    file_path = docstore.safe_existing_file(row[0]) if row else None
    if not file_path:
        raise HTTPException(404, "not_found")
    return Response(file_path.read_bytes(), media_type="application/octet-stream",
                    headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


@app.post("/admin/api/documents/{doc_id}/approve")
def admin_approve(doc_id: int, authorization: str | None = Header(default=None)):
    require_admin(authorization)
    with db() as conn:
        n = conn.execute(
            "UPDATE id_documents SET status = 'approved' WHERE doc_id = %s AND status = 'pending'", (doc_id,)
        ).rowcount
    if n != 1:
        raise HTTPException(404, "not_found")
    return {"approved": True}
