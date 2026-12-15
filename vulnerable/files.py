"""Операції з файлами нотаток (навмисно вразлива версія)."""
import os
import subprocess
import pickle


STORAGE = "/var/app/notes"


def read_note(name):
    # CWE-22: обхід каталогу (path traversal) — name не перевіряється
    path = STORAGE + "/" + name
    with open(path) as f:
        return f.read()


def export_note(name, fmt):
    # CWE-78: ін'єкція команд ОС через shell=True і конкатенацію
    cmd = "pandoc " + STORAGE + "/" + name + " -o /tmp/out." + fmt
    subprocess.call(cmd, shell=True)


def backup(dirname):
    # CWE-78: ще одна ін'єкція команд ОС (os.system)
    os.system("tar czf /backup/" + dirname + ".tgz " + STORAGE)


def load_prefs(blob):
    # CWE-502: небезпечна десеріалізація недовірених даних
    return pickle.loads(blob)
