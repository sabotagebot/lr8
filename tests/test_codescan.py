"""Автотести статичного аналізатора codescan."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from codescan import scan_path, scan_source  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def cwes(result):
    return {f.cwe for f in result.findings}


def test_vulnerable_has_all_classes():
    res = scan_path(os.path.join(ROOT, "vulnerable"))
    expected = {"CWE-89", "CWE-78", "CWE-95", "CWE-502", "CWE-798",
                "CWE-327", "CWE-330", "CWE-79", "CWE-918", "CWE-295", "CWE-489"}
    assert expected <= cwes(res), "не знайдено: %s" % (expected - cwes(res))


def test_fixed_is_clean():
    # головне: виправлена версія не дає жодного хибного спрацювання
    res = scan_path(os.path.join(ROOT, "fixed"))
    assert res.findings == [], [f.title for f in res.findings]


def test_sqli_direct():
    f, _ = scan_source("t.py", "cur.execute('SELECT * FROM t WHERE x=' + v)")
    assert any(x.cwe == "CWE-89" and x.confidence == "high" for x in f)


def test_sqli_via_variable():
    # двокроковий патерн: запит будується, потім виконується
    src = "q = 'SELECT * FROM t WHERE x=' + v\ncur.execute(q)"
    f, _ = scan_source("t.py", src)
    assert any(x.cwe == "CWE-89" and x.confidence == "medium" for x in f)


def test_parameterized_query_is_safe():
    f, _ = scan_source("t.py", "cur.execute('SELECT * FROM t WHERE x=?', (v,))")
    assert not any(x.cwe == "CWE-89" for x in f)


def test_escaped_html_not_flagged():
    src = "import html\ndef p(n):\n    return '<b>' + html.escape(n) + '</b>'"
    f, _ = scan_source("t.py", src)
    assert not any(x.cwe == "CWE-79" for x in f)


def test_unescaped_html_flagged():
    src = "def p(n):\n    return '<b>' + n + '</b>'"
    f, _ = scan_source("t.py", src)
    assert any(x.cwe == "CWE-79" for x in f)


def test_subprocess_list_is_safe():
    f, _ = scan_source("t.py", "import subprocess\nsubprocess.run(['ls', d])")
    assert not any(x.cwe == "CWE-78" for x in f)


def test_shell_true_flagged():
    f, _ = scan_source("t.py", "import subprocess\nsubprocess.call(c, shell=True)")
    assert any(x.cwe == "CWE-78" for x in f)


def test_ssrf_suppressed_when_validated():
    src = ("import urllib.request, urllib.parse\n"
           "def f(u):\n"
           "    p = urllib.parse.urlparse(u)\n"
           "    if p.hostname not in {'a'}:\n"
           "        raise ValueError()\n"
           "    return urllib.request.urlopen(u)")
    f, _ = scan_source("t.py", src)
    assert not any(x.cwe == "CWE-918" for x in f)


def test_severity_sorting():
    res = scan_path(os.path.join(ROOT, "vulnerable"))
    order = [f.severity for f in res.sorted()]
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    assert order == sorted(order, key=lambda s: rank[s])
