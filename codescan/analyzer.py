"""Статичний аналізатор вразливостей Python-коду на основі AST.

Будує абстрактне синтаксичне дерево модуля (ast) і застосовує набір правил,
що розпізнають типові небезпечні конструкції. На відміну від пошуку за текстом,
аналіз AST розуміє структуру коду: він відрізняє виклик функції від її імені,
рядковий літерал від змінної тощо, тому дає менше хибних спрацювань.
"""
import ast
import os
from .model import Finding, ScanResult

# імена змінних, що вказують на секрет (для CWE-798)
SECRET_NAMES = ("password", "passwd", "pwd", "secret", "api_key", "apikey",
                "token", "access_key", "private_key", "dsn")
# слабкі хеш-функції (CWE-327)
WEAK_HASH = ("md5", "sha1")


def _name(node):
    """Повертає крапкове ім'я виклику: os.system, subprocess.call, eval ..."""
    if isinstance(node, ast.Attribute):
        base = _name(node.value)
        return (base + "." if base else "") + node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def _is_dynamic_str(node):
    """Чи є вузол динамічним рядком (конкатенація, формат, f-рядок),
    а не простим літералом? Саме динаміка з введенням небезпечна."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.JoinedStr):  # f"..."
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
            and node.func.attr == "format":
        return True
    return False


def _kw(call, name):
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def _truthy(node):
    return isinstance(node, ast.Constant) and node.value is True


class Scanner(ast.NodeVisitor):
    def __init__(self, path, lines):
        self.path = path
        self.lines = lines
        self.out = []
        # імена змінних, яким присвоєно динамічний рядок (легке відстеження потоку даних)
        self.dyn_vars = set()
        self.has_guard = False

    def visit_FunctionDef(self, node):
        # нова область видимості: успадковує динамічні змінні модуля
        outer_vars, outer_guard = self.dyn_vars, self.has_guard
        self.dyn_vars = set(outer_vars)
        # розпізнавання "санітайзера": чи є у функції перевірка введення
        self.has_guard = _has_guard(node)
        self.generic_visit(node)
        self.dyn_vars, self.has_guard = outer_vars, outer_guard

    visit_AsyncFunctionDef = visit_FunctionDef

    def add(self, node, rule, cwe, title, sev, conf, rec):
        ln = getattr(node, "lineno", 1)
        code = self.lines[ln - 1].strip() if 0 < ln <= len(self.lines) else ""
        self.out.append(Finding(rule, cwe, title, sev, conf, self.path, ln, code, rec))

    # --- присвоєння: вшиті секрети + відстеження динамічних рядків -------
    def visit_Assign(self, node):
        # запам'ятати змінні, що містять динамічно побудований рядок
        if _is_dynamic_str(node.value):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self.dyn_vars.add(t.id)
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str) \
                and node.value.value:
            for t in node.targets:
                nm = getattr(t, "id", "").lower()
                if any(s in nm for s in SECRET_NAMES):
                    self.add(node, "PY-HARDCODED", "CWE-798",
                             "Вшиті у код облікові дані", "high", "medium",
                             "Зберігати секрети поза кодом: змінні середовища або сховище секретів.")
        self.generic_visit(node)

    # --- виклики -------------------------------------------------------
    def visit_Call(self, node):
        fn = _name(node.func)
        short = fn.split(".")[-1]
        args = node.args

        # CWE-89: SQL-ін'єкція (прямий динамічний рядок або змінна з нього)
        if short in ("execute", "executescript", "executemany") and args:
            a0 = args[0]
            direct = _is_dynamic_str(a0)
            via_var = isinstance(a0, ast.Name) and a0.id in self.dyn_vars
            if direct or via_var:
                self.add(node, "PY-SQLI", "CWE-89",
                         "SQL-ін'єкція (динамічний запит)", "critical",
                         "high" if direct else "medium",
                         "Застосовувати параметризовані запити (плейсхолдери ?/%s), а не конкатенацію.")

        # CWE-78: ін'єкція команд ОС
        if fn in ("os.system", "os.popen"):
            self.add(node, "PY-CMD", "CWE-78", "Ін'єкція команд ОС", "critical",
                     "high" if args and _is_dynamic_str(args[0]) else "medium",
                     "Не викликати оболонку з конкатенованим рядком; subprocess зі списком аргументів без shell=True.")
        if fn.startswith("subprocess.") and _truthy(_kw(node, "shell")):
            dyn = args and _is_dynamic_str(args[0])
            self.add(node, "PY-CMD", "CWE-78", "Виклик subprocess з shell=True",
                     "critical" if dyn else "high", "high" if dyn else "medium",
                     "Передавати аргументи списком без shell=True; за потреби екранувати через shlex.quote.")

        # CWE-95: виконання коду
        if fn in ("eval", "exec"):
            self.add(node, "PY-EVAL", "CWE-95",
                     "Виконання коду з введення (eval/exec)", "critical", "high",
                     "Прибрати eval/exec; для чисел використати ast.literal_eval, для логіки — явний розбір.")

        # CWE-502: небезпечна десеріалізація
        if fn in ("pickle.loads", "pickle.load"):
            self.add(node, "PY-PICKLE", "CWE-502", "Десеріалізація pickle",
                     "high", "high",
                     "Не десеріалізувати недовірені дані через pickle; використати JSON.")
        if fn in ("yaml.load",) and not _kw(node, "Loader"):
            self.add(node, "PY-YAML", "CWE-502", "yaml.load без SafeLoader",
                     "high", "high", "Використати yaml.safe_load() замість yaml.load().")

        # CWE-327: слабкі хеші
        if fn.startswith("hashlib.") and short in WEAK_HASH:
            self.add(node, "PY-WEAKHASH", "CWE-327",
                     "Слабка хеш-функція (%s)" % short, "medium", "high",
                     "Для паролів застосовувати bcrypt/scrypt/PBKDF2 з сіллю; для цілісності — SHA-256.")

        # CWE-330: небезпечна випадковість
        if fn.startswith("random.") and short in ("random", "randint", "choice",
                                                   "randrange", "getrandbits"):
            self.add(node, "PY-RANDOM", "CWE-330",
                     "Небезпечне джерело випадковості", "medium", "low",
                     "Для токенів і паролів використовувати модуль secrets.")

        # CWE-295: вимкнена перевірка TLS
        if fn == "ssl._create_unverified_context":
            self.add(node, "PY-TLS", "CWE-295", "Вимкнено перевірку TLS-сертифіката",
                     "high", "high", "Використовувати перевірений контекст; не вимикати перевірку сертифіката.")
        if _false(_kw(node, "verify")) or _false(_kw(node, "check_hostname")):
            self.add(node, "PY-TLS", "CWE-295", "Вимкнено перевірку TLS (verify=False)",
                     "high", "high", "Не передавати verify=False / check_hostname=False.")

        # CWE-918: потенційний SSRF (придушується, якщо у функції є перевірка URL)
        if fn in ("urllib.request.urlopen", "requests.get", "requests.post") \
                and args and not isinstance(args[0], ast.Constant) and not self.has_guard:
            self.add(node, "PY-SSRF", "CWE-918",
                     "Запит за адресою з введення (SSRF)", "medium", "low",
                     "Перевіряти URL за білим списком хостів і схем перед запитом.")

        # CWE-489: режим налагодження
        if short == "run" and _truthy(_kw(node, "debug")):
            self.add(node, "PY-DEBUG", "CWE-489", "Увімкнено режим налагодження",
                     "medium", "medium", "Вимкнути debug у робочому середовищі (налаштування з оточення).")

        self.generic_visit(node)

    # --- повернення HTML без екранування (XSS) -------------------------
    def visit_Return(self, node):
        v = node.value
        if isinstance(v, ast.BinOp) and isinstance(v.op, ast.Add):
            parts = _flatten_add(v)
            txt = "".join(p.value for p in parts
                          if isinstance(p, ast.Constant) and isinstance(p.value, str))
            # небезпечно лише коли гола змінна вставляється без екранування;
            # html.escape(name) — це Call, тому хибного спрацювання немає
            bare_var = any(isinstance(p, ast.Name) for p in parts)
            if "<" in txt and ">" in txt and bare_var:
                self.add(node, "PY-XSS", "CWE-79",
                         "Формування HTML без екранування (XSS)", "high", "medium",
                         "Екранувати дані (html.escape) або використовувати шаблонізатор з автоекрануванням.")
        self.generic_visit(node)


def _false(node):
    return isinstance(node, ast.Constant) and node.value is False


def _flatten_add(node):
    """Розгортає ланцюг конкатенації a + b + c у список операндів верхнього рівня."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _flatten_add(node.left) + _flatten_add(node.right)
    return [node]


def _has_guard(func_node):
    """Чи містить функція перевірку введення (санітайзер): розбір URL,
    перевірку входження у множину/список або виняток. Використовується,
    щоб не давати хибних спрацювань SSRF там, де URL перевіряється."""
    for n in ast.walk(func_node):
        if isinstance(n, ast.Call) and _name(n.func) in (
                "urllib.parse.urlparse", "urlparse"):
            return True
        if isinstance(n, ast.Compare) and any(
                isinstance(op, (ast.In, ast.NotIn)) for op in n.ops):
            return True
        if isinstance(n, ast.Raise):
            return True
    return False


def scan_source(path, source):
    lines = source.splitlines()
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError as e:
        f = Finding("PY-SYNTAX", "-", "Синтаксична помилка (код не розібрано)",
                    "info", "high", path, e.lineno or 1, (e.text or "").strip(),
                    "Виправити синтаксис, щоб код можна було проаналізувати.")
        return [f], len(lines)
    s = Scanner(path, lines)
    s.visit(tree)
    return s.out, len(lines)


def scan_path(root):
    res = ScanResult()
    files = []
    if os.path.isfile(root):
        files = [root]
    else:
        for dp, _, fns in os.walk(root):
            for fn in fns:
                if fn.endswith(".py"):
                    files.append(os.path.join(dp, fn))
    for fp in sorted(files):
        with open(fp, encoding="utf-8") as fh:
            src = fh.read()
        found, nlines = scan_source(fp, src)
        res.findings.extend(found)
        res.files_scanned += 1
        res.lines_scanned += nlines
    return res
