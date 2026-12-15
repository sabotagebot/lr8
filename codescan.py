#!/usr/bin/env python3
"""codescan — статичний аналізатор вразливостей Python-коду (CLI).

Приклади:
    python codescan.py vulnerable/
    python codescan.py vulnerable/ --html report/scan.html --json report/scan.json
    python codescan.py fixed/ --fail-on high   # ненульовий код, якщо є high+
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from codescan import scan_path                      # noqa: E402
from codescan.report import console, to_json, to_html  # noqa: E402
from codescan.model import SEVERITY_ORDER            # noqa: E402


def main(argv=None):
    ap = argparse.ArgumentParser(description="Статичний аналізатор вразливостей Python-коду")
    ap.add_argument("path", help="файл або каталог для аналізу")
    ap.add_argument("--html", help="зберегти HTML-звіт за вказаним шляхом")
    ap.add_argument("--json", help="зберегти JSON-звіт за вказаним шляхом")
    ap.add_argument("--no-color", action="store_true", help="без ANSI-кольорів у консолі")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                    help="вийти з кодом 1, якщо є знахідки цього рівня або вище")
    a = ap.parse_args(argv)

    res = scan_path(a.path)
    print(console(res, use_color=None if not a.no_color else False))

    for opt, fn in ((a.json, to_json), (a.html, to_html)):
        if opt:
            os.makedirs(os.path.dirname(os.path.abspath(opt)), exist_ok=True)
            with open(opt, "w", encoding="utf-8") as fh:
                fh.write(fn(res))
            print("Звіт збережено: %s" % opt)

    if a.fail_on:
        thr = SEVERITY_ORDER[a.fail_on]
        if any(SEVERITY_ORDER.get(f.severity, 9) <= thr for f in res.findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
