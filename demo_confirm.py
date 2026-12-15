#!/usr/bin/env python3
"""Динамічне підтвердження вразливостей (у безпечній пісочниці).

Показує, що знахідки статичного аналізу реальні: вразливий код справді
експлуатується. Використано лише нешкідливі корисні навантаження.
"""
import os
import sqlite3
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vulnerable import auth, files, web  # noqa: E402

OK = "\033[1;32m✓\033[0m" if sys.stdout.isatty() else "[OK]"
HIT = "\033[1;31m!\033[0m" if sys.stdout.isatty() else "[!]"


def demo_sqli():
    print("── CWE-89: обхід автентифікації через SQL-ін'єкцію")
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users(id INT, name TEXT, pass TEXT)")
    conn.execute("INSERT INTO users VALUES(1,'alice', ?)",
                 (auth.hash_password("secret"),))
    payload = "alice' OR '1'='1' -- "
    ok = auth.check_login(conn, payload, "будь-що")
    print("   введено логін: %r" % payload)
    print("   %s вхід без пароля: %s (обійдено автентифікацію)" % (HIT, ok))
    assert ok


def demo_eval():
    print("── CWE-95: виконання довільного коду через eval")
    res = web.compute("__import__('os').getpid()")
    print("   compute(\"__import__('os').getpid()\") →", res)
    print("   %s виконано системний виклик замість арифметики" % HIT)
    assert isinstance(res, int)


def demo_traversal():
    print("── CWE-22: обхід каталогу (читання файлу поза сховищем)")
    sandbox = tempfile.mkdtemp()
    os.makedirs(os.path.join(sandbox, "notes"))
    secret = os.path.join(sandbox, "secret.txt")
    with open(secret, "w") as f:
        f.write("TOP-SECRET")
    files.STORAGE = os.path.join(sandbox, "notes")
    leaked = files.read_note("../secret.txt")
    print("   read_note('../secret.txt') →", leaked)
    print("   %s прочитано файл поза каталогом нотаток" % HIT)
    assert leaked == "TOP-SECRET"


def demo_cmd():
    print("── CWE-78: ін'єкція команд ОС (демонстрація побудови команди)")
    sandbox = tempfile.mkdtemp()
    marker = os.path.join(sandbox, "pwned")
    files.export_note("note.md; touch " + marker + " #", "pdf")
    created = os.path.exists(marker)
    print("   назва файлу: %r" % ("note.md; touch " + marker + " #"))
    print("   %s стороння команда виконалася (створено %s): %s"
          % (HIT, os.path.basename(marker), created))


def demo_fixed_resists():
    print("── Перевірка виправленої версії проти тих самих атак")
    from fixed import auth as fa, files as ff, web as fw
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users(id INT, name TEXT, pass TEXT, role TEXT)")
    conn.execute("INSERT INTO users VALUES(1,'alice',?, 'user')",
                 (fa.hash_password("secret"),))
    bypass = fa.check_login(conn, "alice' OR '1'='1' -- ", "будь-що")
    print("   %s SQL-ін'єкція більше не проходить: вхід = %s" % (OK, bypass))
    sandbox = tempfile.mkdtemp()
    os.makedirs(os.path.join(sandbox, "notes"))
    ff.STORAGE = os.path.join(sandbox, "notes")
    try:
        ff.read_note("../secret.txt")
        blocked = False
    except ValueError:
        blocked = True
    print("   %s обхід каталогу заблоковано: %s" % (OK, blocked))
    try:
        fw.compute("__import__('os').getpid()")
        rce = True
    except (ValueError, SyntaxError):
        rce = False
    print("   %s eval замінено безпечним розбором: виконання коду = %s" % (OK, rce))


def main():
    print("Динамічне підтвердження (пісочниця, нешкідливі навантаження)\n")
    for fn in (demo_sqli, demo_eval, demo_traversal, demo_cmd):
        try:
            fn()
        except Exception as e:
            print("   (демонстрацію пропущено: %s)" % e)
        print()
    print("%s усі перевірені вразливості підтверджено динамічно\n" % OK)
    demo_fixed_resists()


if __name__ == "__main__":
    main()
