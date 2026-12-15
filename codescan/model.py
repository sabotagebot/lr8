"""Моделі даних сканера."""
from dataclasses import dataclass, field, asdict
from typing import List

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_UA = {
    "critical": "Критичний",
    "high": "Високий",
    "medium": "Середній",
    "low": "Низький",
    "info": "Інфо",
}
CONFIDENCE_UA = {"high": "висока", "medium": "середня", "low": "низька"}


@dataclass
class Finding:
    rule_id: str          # напр. "PY-SQLI"
    cwe: str              # напр. "CWE-89"
    title: str            # коротка назва
    severity: str         # critical/high/medium/low/info
    confidence: str       # high/medium/low
    file: str
    line: int
    code: str             # рядок коду
    recommendation: str   # як виправити

    def as_dict(self):
        return asdict(self)


@dataclass
class ScanResult:
    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    lines_scanned: int = 0

    def sorted(self):
        return sorted(
            self.findings,
            key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.file, f.line),
        )

    def counts(self):
        c = {}
        for f in self.findings:
            c[f.severity] = c.get(f.severity, 0) + 1
        return c
