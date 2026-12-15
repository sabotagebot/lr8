"""Веб-обробники (навмисно вразлива версія)."""
import urllib.request
import ssl
import yaml  # сторонній модуль у реальному проєкті


def render_profile(name):
    # CWE-79: формування HTML без екранування (XSS)
    return "<h1>Вітаємо, " + name + "</h1>"


def compute(expr):
    # CWE-95: виконання виразу з введення користувача
    return eval(expr)


def fetch(url):
    # CWE-918 + CWE-295: SSRF і вимкнена перевірка сертифіката
    ctx = ssl._create_unverified_context()
    return urllib.request.urlopen(url, context=ctx).read()


def load_config(text):
    # CWE-502: небезпечне завантаження YAML
    return yaml.load(text)


def run(app):
    # CWE-489: режим налагодження увімкнено у коді
    app.run(debug=True, host="0.0.0.0")
