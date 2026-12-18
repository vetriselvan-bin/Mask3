"""Safe logging: scrubs secrets and PII-looking values from every log record."""

from __future__ import annotations

import logging
import re
from typing import Iterable

REDACTED = "[REDACTED]"

# Value-level patterns that must never reach a log line.
_PII_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)\b(postgres(?:ql)?(?:\+\w+)?|mysql(?:\+\w+)?)://([^:/\s@]+):([^@\s]+)@"), r"\1://\2:[REDACTED]@"),
    (re.compile(r"(?i)\b(password|passwd|pwd|pw|secret|token|authorization|api[_-]?key)\b(\s*[=:]\s*)(\S+)"), r"\1\2[REDACTED]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+"), "Bearer [REDACTED]"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "[EMAIL]"),
    (re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), "[PAN]"),
    (re.compile(r"(?<!\d)\d(?:[ -]?\d){11,18}(?!\d)"), "[NUMBER]"),
    (re.compile(r"(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)"), "[PHONE]"),
]


def scrub(text: str, secrets: Iterable[str] = ()) -> str:
    for s in secrets:
        if s:
            text = text.replace(s, REDACTED)
    for pattern, repl in _PII_PATTERNS:
        text = pattern.sub(repl, text)
    return text


class RedactingFilter(logging.Filter):
    """Formats the record, scrubs it, then stores it back as a plain message."""

    def __init__(self, secrets: Iterable[str] = ()):
        super().__init__()
        self._secrets = [s for s in secrets if s]

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # malformed format args - never let logging crash the app
            message = str(record.msg)
        record.msg = scrub(message, self._secrets)
        record.args = ()
        if record.exc_info and record.exc_info[1] is not None:
            # exception text can embed connection strings or values; keep only the type
            record.exc_text = f"{record.exc_info[0].__name__}: {scrub(str(record.exc_info[1]), self._secrets)}"
            record.exc_info = None
        return True


def configure_logging(level: str = "INFO", secrets: Iterable[str] = ()) -> None:
    root = logging.getLogger()
    root.setLevel(level.upper())
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    handler.addFilter(RedactingFilter(secrets))
    for h in list(root.handlers):
        if getattr(h, "_maskx", False):
            root.removeHandler(h)
    handler._maskx = True  # type: ignore[attr-defined]
    root.addHandler(handler)
    # Keep SQLAlchemy quiet: its echo output includes bound parameter values (potential PII).
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)

