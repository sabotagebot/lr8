"""Автентифікація користувачів (навмисно вразлива версія).

УВАГА: цей код містить навмисні вразливості для навчального аналізу.
Не використовувати у реальних застосунках.
"""
import hashlib
import sqlite3
import random

# CWE-798: вшиті у код облікові дані
ADMIN_PASSWORD = "P@ssw0rd123"
API_KEY = "sk_live_51H8xQe2eZvKYlo2C0a1b2c3d4e5f6g7h"
DB_DSN = "postgres://admin:admin@10.0.0.5:5432/app"


def hash_password(password):
    # CWE-327: слабка хеш-функція без солі
    return hashlib.md5(password.encode()).hexdigest()


def check_login(conn, username, password):
    cur = conn.cursor()
    # CWE-89: SQL-ін'єкція через конкатенацію рядків
    query = "SELECT id FROM users WHERE name = '" + username + \
            "' AND pass = '" + hash_password(password) + "'"
    cur.execute(query)
    return cur.fetchone() is not None


def is_admin(username):
    # CWE-697: порівняння, що легко обійти (небезпечна логіка)
    if username == "admin" or username == ADMIN_PASSWORD:
        return True
    return False


def make_reset_token():
    # CWE-330: небезпечне джерело випадковості для токена безпеки
    return str(random.randint(100000, 999999))
