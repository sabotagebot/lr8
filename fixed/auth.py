"""Автентифікація користувачів (виправлена версія).

Усунуто: вшиті секрети, слабке хешування, SQL-ін'єкцію, небезпечну
випадковість, небезпечну логіку перевірки прав.
"""
import hashlib
import hmac
import os
import secrets

# CWE-798 → секрети з оточення, а не з коду
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")
API_KEY = os.environ.get("API_KEY")
DB_DSN = os.environ.get("DB_DSN")

_PBKDF2_ITERS = 600_000


def hash_password(password, salt=None):
    # CWE-327 → PBKDF2-HMAC-SHA256 із сіллю
    if salt is None:
        salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _PBKDF2_ITERS)
    return salt.hex() + "$" + dk.hex()


def verify_password(password, stored):
    salt_hex, _ = stored.split("$", 1)
    cand = hash_password(password, bytes.fromhex(salt_hex))
    return hmac.compare_digest(cand, stored)


def check_login(conn, username, password):
    cur = conn.cursor()
    # CWE-89 → параметризований запит
    cur.execute("SELECT pass FROM users WHERE name = ?", (username,))
    row = cur.fetchone()
    if not row:
        return False
    return verify_password(password, row[0])


def is_admin(conn, username):
    # CWE-697 → перевірка ролі в БД, без порівняння з паролем
    cur = conn.cursor()
    cur.execute("SELECT role FROM users WHERE name = ?", (username,))
    row = cur.fetchone()
    return bool(row) and row[0] == "admin"


def make_reset_token():
    # CWE-330 → криптографічно стійкий токен
    return secrets.token_urlsafe(32)
