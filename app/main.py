"""教材用の会員制ポータル（架空データ・ローカル専用）。"""
import base64
import hashlib
import hmac
import os
import pathlib
import secrets
import time

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel

import ppm
from maint_console import router as maint_router

SERVICE = "jusnity-member-portal-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
PW_ENC_KEY = os.environ["LAB_PW_ENC_KEY"]
UPLOAD_ROOT = pathlib.Path(os.environ.get("LAB_UPLOAD_ROOT", "/data/uploads"))
ADMIN_USER = os.environ.get("LAB_ADMIN_USER", "lab_admin")
ADMIN_PASSWORD = os.environ.get("LAB_ADMIN_PASSWORD", "")
# 管理者の追加認証（TOTP）の秘密。登録はしてあるが、ログイン処理では使っていない
ADMIN_TOTP_SECRET = os.environ.get("LAB_ADMIN_TOTP_SECRET", "")
MAX_UPLOAD_BYTES = 4 * 1024 * 1024

app = FastAPI(title="lab member portal", docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(maint_router)
ADMIN_SESSIONS: dict[str, float] = {}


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


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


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


# ---- 会員登録・ログイン・パスワード再設定 ----

@app.post("/api/register", status_code=201)
def register(body: RegisterIn):
    email = body.email.strip().lower()
    if "@" not in email or not body.display_name.strip() or not body.password:
        raise HTTPException(400, "invalid_input")
    try:
        with db() as conn:
            member_id = conn.execute(
                "INSERT INTO members (email, display_name, prefecture, password_enc) "
                "VALUES (%s, %s, %s, pgp_sym_encrypt(%s, %s)) RETURNING member_id",
                (email, body.display_name.strip()[:40], body.prefecture, body.password, PW_ENC_KEY),
            ).fetchone()[0]
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "email_already_registered") from None
    return {"member_id": member_id}


@app.post("/api/login")
def login(body: LoginIn):
    with db() as conn:
        row = conn.execute(
            "SELECT member_id FROM members WHERE email = %s AND status = 'active' "
            "AND password_enc IS NOT NULL AND pgp_sym_decrypt(password_enc, %s) = %s",
            (body.email.strip().lower(), PW_ENC_KEY, body.password),
        ).fetchone()
        if not row:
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
    if not body.new_password:
        raise HTTPException(400, "invalid_input")
    with db() as conn:
        with conn.transaction():
            row = conn.execute(
                "UPDATE password_resets SET used_at = now() WHERE token_sha256 = %s AND used_at IS NULL "
                "AND expires_at > now() RETURNING member_id",
                (hashlib.sha256(body.token.encode()).hexdigest(),),
            ).fetchone()
            if not row:
                raise HTTPException(400, "invalid_or_expired_token")
            conn.execute(
                "UPDATE members SET password_enc = pgp_sym_encrypt(%s, %s) WHERE member_id = %s",
                (body.new_password, PW_ENC_KEY, row[0]),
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


# ---- 本人確認書類 ----

def doc_paths(doc_id: int) -> tuple[pathlib.Path, pathlib.Path]:
    name = f"doc-{doc_id:04d}.ppm"
    return UPLOAD_ROOT / "originals" / name, UPLOAD_ROOT / "thumbs" / name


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
        thumb = ppm.make_thumbnail(data)  # 運営の確認用に縮小画像を自動で作る
    except ValueError:
        raise HTTPException(400, "unsupported_format") from None
    with db() as conn:
        doc_id = conn.execute(
            "INSERT INTO id_documents (member_id, file_name, status) VALUES (%s, %s, 'pending') RETURNING doc_id",
            (member_id, body.file_name[:100]),
        ).fetchone()[0]
        original, thumbnail = doc_paths(doc_id)
        original.parent.mkdir(parents=True, exist_ok=True)
        thumbnail.parent.mkdir(parents=True, exist_ok=True)
        original.write_bytes(data)
        thumbnail.write_bytes(thumb)
        conn.execute(
            "UPDATE id_documents SET original_path = %s, thumb_path = %s WHERE doc_id = %s",
            (str(original), str(thumbnail), doc_id),
        )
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
    if not row or not row[0] or not pathlib.Path(row[0]).is_file():
        raise HTTPException(404, "not_found")
    return Response(pathlib.Path(row[0]).read_bytes(), media_type="application/octet-stream",
                    headers={"Cache-Control": "no-store"})


@app.delete("/api/me/id-documents/{doc_id}")
def delete_document(doc_id: int, authorization: str | None = Header(default=None)):
    member_id = current_member(authorization)
    with db() as conn:
        row = conn.execute(
            "SELECT original_path FROM id_documents WHERE doc_id = %s AND member_id = %s AND status <> 'deleted'",
            (doc_id, member_id),
        ).fetchone()
        if not row:
            raise HTTPException(404, "not_found")
        if row[0]:
            pathlib.Path(row[0]).unlink(missing_ok=True)
        conn.execute(
            "UPDATE id_documents SET status = 'deleted', deleted_at = now(), original_path = NULL WHERE doc_id = %s",
            (doc_id,),
        )
    return {"deleted": True}


# ---- 管理画面（書類の審査） ----

def require_admin(authorization: str | None) -> None:
    token = bearer(authorization)
    expires = ADMIN_SESSIONS.get(token)
    if not expires or expires < time.time():
        raise HTTPException(401, "authentication_required")


@app.post("/admin/api/login")
def admin_login(body: AdminLoginIn):
    if not (ADMIN_PASSWORD and same(body.username, ADMIN_USER) and same(body.password, ADMIN_PASSWORD)):
        raise HTTPException(401, "invalid_credentials")
    token = secrets.token_urlsafe(24)
    ADMIN_SESSIONS[token] = time.time() + 1800
    return {"token": token}


@app.get("/admin/api/documents")
def admin_documents(authorization: str | None = Header(default=None)):
    require_admin(authorization)
    with db() as conn:
        rows = conn.execute(
            "SELECT d.doc_id, d.member_id, m.display_name, d.status, d.original_path IS NOT NULL, d.thumb_path IS NOT NULL "
            "FROM id_documents d JOIN members m USING (member_id) ORDER BY d.doc_id"
        ).fetchall()
    return {"documents": [
        {"doc_id": r[0], "member_id": r[1], "display_name": r[2], "status": r[3], "has_original": r[4], "has_thumbnail": r[5]}
        for r in rows
    ]}


def _admin_file(doc_id: int, column: str) -> Response:
    with db() as conn:
        row = conn.execute(f"SELECT {column} FROM id_documents WHERE doc_id = %s", (doc_id,)).fetchone()
    if not row or not row[0] or not pathlib.Path(row[0]).is_file():
        raise HTTPException(404, "not_found")
    return Response(pathlib.Path(row[0]).read_bytes(), media_type="application/octet-stream",
                    headers={"Cache-Control": "no-store"})


@app.get("/admin/api/documents/{doc_id}/file")
def admin_document_file(doc_id: int, authorization: str | None = Header(default=None)):
    require_admin(authorization)
    return _admin_file(doc_id, "original_path")


@app.get("/admin/api/documents/{doc_id}/thumbnail")
def admin_document_thumbnail(doc_id: int, authorization: str | None = Header(default=None)):
    require_admin(authorization)
    return _admin_file(doc_id, "thumb_path")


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
