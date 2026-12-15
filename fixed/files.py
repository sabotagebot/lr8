"""Операції з файлами нотаток (виправлена версія).

Усунуто: обхід каталогу, дві ін'єкції команд ОС, небезпечну десеріалізацію.
"""
import json
import os
import subprocess

STORAGE = "/var/app/notes"
_ALLOWED_FMT = {"pdf", "html", "docx"}


def _safe_path(name):
    # CWE-22 → нормалізація і перевірка, що шлях лишається в межах STORAGE
    base = os.path.realpath(STORAGE)
    path = os.path.realpath(os.path.join(base, name))
    if path != base and not path.startswith(base + os.sep):
        raise ValueError("неприпустиме ім'я файлу")
    return path


def read_note(name):
    with open(_safe_path(name)) as f:
        return f.read()


def export_note(name, fmt):
    # CWE-78 → список аргументів без shell, формат з білого списку
    if fmt not in _ALLOWED_FMT:
        raise ValueError("непідтримуваний формат")
    subprocess.run(["pandoc", _safe_path(name), "-o", "/tmp/out." + fmt], check=True)


def backup(dirname):
    # CWE-78 → ім'я архіву перевірено, аргументи списком
    if not dirname.isalnum():
        raise ValueError("неприпустиме ім'я")
    subprocess.run(["tar", "czf", "/backup/%s.tgz" % dirname, STORAGE], check=True)


def load_prefs(blob):
    # CWE-502 → JSON замість pickle
    return json.loads(blob)
