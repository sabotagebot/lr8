"""Веб-обробники (виправлена версія).

Усунуто: XSS, виконання коду, SSRF, вимкнену перевірку TLS, небезпечний YAML,
режим налагодження у коді.
"""
import ast
import html
import os
import urllib.parse
import urllib.request

import yaml

_ALLOWED_HOSTS = {"api.internal.example.com"}


def render_profile(name):
    # CWE-79 → екранування даних перед вставкою в HTML
    return "<h1>Вітаємо, " + html.escape(name) + "</h1>"


def compute(expr):
    # CWE-95 → безпечний розбір літералів замість eval
    return ast.literal_eval(expr)


def fetch(url):
    # CWE-918 + CWE-295 → білий список хостів/схем, перевірка TLS типова (без контексту)
    parts = urllib.parse.urlparse(url)
    if parts.scheme != "https" or parts.hostname not in _ALLOWED_HOSTS:
        raise ValueError("недозволена адреса")
    return urllib.request.urlopen(url, timeout=5).read()


def load_config(text):
    # CWE-502 → безпечне завантаження YAML
    return yaml.safe_load(text)


def run(app):
    # CWE-489 → debug вимкнено, керується оточенням
    debug = os.environ.get("APP_DEBUG") == "1"
    app.run(debug=debug, host="127.0.0.1")
