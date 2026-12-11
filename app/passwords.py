"""パスワードの一方向ハッシュ（scrypt・ソルト付き）とパスワードのルール。

保存形式：$scrypt$ln=17,r=8,p=1$<ソルト(base64)>$<ハッシュ(base64)>
OWASP Password Storage Cheat Sheet の scrypt の最小構成（N=2^17, r=8, p=1）に合わせている。
暗号化と違って元に戻せないため、DB と設定を読まれても平文のパスワードは得られない。
"""
import base64
import hashlib
import hmac
import os
import re

LN, R, P = 17, 8, 1
DKLEN = 32
MAXMEM = 256 * 1024 * 1024
MAX_PASSWORD_LENGTH = 128
_FORMAT = re.compile(r"^\$scrypt\$ln=(\d+),r=(\d+),p=(\d+)\$([A-Za-z0-9+/]+)\$([A-Za-z0-9+/]+)$")

# 推測されやすいパスワードの例（教材用の最小限の一覧。実運用では漏えい済みパスワードの一覧なども使う）
COMMON_PASSWORDS = {
    "password", "password1", "password123", "12345678", "123456789", "1234567890",
    "qwertyui", "qwerty123", "11111111", "abcd1234", "iloveyou", "letmein1",
}


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text + "=" * (-len(text) % 4))


def _derive(password: str, salt: bytes, ln: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=1 << ln, r=r, p=p, maxmem=MAXMEM, dklen=DKLEN)


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    return f"$scrypt$ln={LN},r={R},p={P}${_b64(salt)}${_b64(_derive(password, salt, LN, R, P))}"


def verify_password(password: str, stored: str | None) -> bool:
    if len(password) > MAX_PASSWORD_LENGTH:
        return False
    m = _FORMAT.match(stored or "")
    if not m:
        return False
    ln, r, p = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if not (14 <= ln <= 20 and 1 <= r <= 16 and 1 <= p <= 4):
        return False
    expected = _unb64(m.group(5))
    return hmac.compare_digest(_derive(password, _unb64(m.group(4)), ln, r, p), expected)


_DUMMY = None


def burn_time(password: str) -> None:
    """存在しない会員でも同じだけ計算して、応答時間から登録の有無を推測させない。"""
    global _DUMMY
    if _DUMMY is None:
        _DUMMY = hash_password("lab-dummy-password")
    verify_password(password[:MAX_PASSWORD_LENGTH], _DUMMY)


def password_problem(password: str, email: str) -> str | None:
    """パスワードのルール（8文字以上・128文字以下・推測されやすいものの禁止）。問題がなければ None。"""
    if len(password) < 8:
        return "too_short"
    if len(password) > MAX_PASSWORD_LENGTH:
        return "too_long"
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS or lowered == email.split("@", 1)[0].lower():
        return "too_common"
    return None
