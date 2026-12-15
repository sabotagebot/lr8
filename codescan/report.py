"""Формування звітів сканера: консоль, JSON, HTML."""
import json
import html
import sys
from .model import SEVERITY_UA, CONFIDENCE_UA

COLOR = {"critical": "\033[1;37;41m", "high": "\033[1;31m", "medium": "\033[1;33m",
         "low": "\033[1;36m", "info": "\033[1;30m"}
RESET = "\033[0m"


def console(result, use_color=None):
    if use_color is None:
        use_color = sys.stdout.isatty()
    out = []
    c = result.counts()
    out.append("Переглянуто файлів: %d, рядків: %d" % (result.files_scanned, result.lines_scanned))
    summary = "  ".join("%s: %d" % (SEVERITY_UA[s], c[s])
                        for s in ("critical", "high", "medium", "low", "info") if s in c)
    out.append("Знайдено вразливостей: %d    %s" % (len(result.findings), summary))
    out.append("")
    for f in result.sorted():
        tag = SEVERITY_UA[f.severity].upper()
        if use_color:
            tag = COLOR[f.severity] + " " + tag + " " + RESET
        else:
            tag = "[%s]" % tag
        out.append("%s %s  %s" % (tag, f.cwe, f.title))
        out.append("    %s:%d  (впевненість: %s)" % (f.file, f.line, CONFIDENCE_UA[f.confidence]))
        out.append("    > %s" % f.code)
        out.append("    ↳ %s" % f.recommendation)
        out.append("")
    return "\n".join(out)


def to_json(result):
    return json.dumps({
        "summary": {"files": result.files_scanned, "lines": result.lines_scanned,
                    "total": len(result.findings), "by_severity": result.counts()},
        "findings": [f.as_dict() for f in result.sorted()],
    }, ensure_ascii=False, indent=2)


_CSS = """body{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f5f6f8;color:#1a1a2e}
header{background:#1a1a2e;color:#fff;padding:22px 28px}header h1{margin:0;font-size:20px}
.sub{opacity:.8;font-size:13px;margin-top:4px}.wrap{max-width:1000px;margin:20px auto;padding:0 16px}
.card{background:#fff;border-radius:10px;padding:16px 18px;margin:12px 0;border-left:5px solid #ccc;box-shadow:0 1px 3px rgba(0,0,0,.08)}
.critical{border-color:#b00020}.high{border-color:#e53935}.medium{border-color:#fb8c00}.low{border-color:#00acc1}.info{border-color:#8e8e8e}
.badge{display:inline-block;padding:2px 9px;border-radius:12px;color:#fff;font-size:12px;font-weight:600}
.b-critical{background:#b00020}.b-high{background:#e53935}.b-medium{background:#fb8c00}.b-low{background:#00acc1}.b-info{background:#8e8e8e}
.loc{color:#555;font-size:12px;margin:6px 0}code{background:#f0f0f4;padding:1px 5px;border-radius:4px;font-family:Menlo,Consolas,monospace}
pre{background:#272822;color:#f8f8f2;padding:10px 12px;border-radius:6px;overflow:auto;font-size:13px;margin:8px 0}
.rec{background:#eef7ee;border-radius:6px;padding:8px 10px;font-size:13px}.pill{display:inline-block;margin-right:8px;font-size:12px;color:#666}
.tiles{display:flex;gap:10px;flex-wrap:wrap}.tile{background:#fff;border-radius:8px;padding:10px 16px;text-align:center;box-shadow:0 1px 3px rgba(0,0,0,.08)}
.tile b{display:block;font-size:22px}"""


def to_html(result):
    c = result.counts()
    tiles = "".join(
        '<div class="tile"><b style="color:%s">%d</b>%s</div>' % (
            {"critical": "#b00020", "high": "#e53935", "medium": "#fb8c00",
             "low": "#00acc1", "info": "#8e8e8e"}[s], c[s], SEVERITY_UA[s])
        for s in ("critical", "high", "medium", "low", "info") if s in c)
    rows = []
    for f in result.sorted():
        rows.append(
            '<div class="card %s"><span class="badge b-%s">%s</span> '
            '<span class="pill">%s</span> <b>%s</b>'
            '<div class="loc">%s : рядок %d — впевненість: %s</div>'
            '<pre>%s</pre><div class="rec">🛠 %s</div></div>' % (
                f.severity, f.severity, SEVERITY_UA[f.severity], f.cwe,
                html.escape(f.title), html.escape(f.file), f.line,
                CONFIDENCE_UA[f.confidence], html.escape(f.code),
                html.escape(f.recommendation)))
    return ("<!doctype html><html lang='uk'><head><meta charset='utf-8'>"
            "<title>Звіт статичного аналізу</title><style>%s</style></head><body>"
            "<header><h1>Звіт статичного аналізу коду</h1>"
            "<div class='sub'>Файлів: %d · рядків: %d · знайдено: %d</div></header>"
            "<div class='wrap'><div class='tiles'>%s</div>%s</div></body></html>" % (
                _CSS, result.files_scanned, result.lines_scanned,
                len(result.findings), tiles, "".join(rows)))
