"""Security event log (module 3, variant 6).

Format: plain text file, one entry per line, fields separated by " | ":

    2026-12-02T10:15:30.123456Z | user=jan | ip=127.0.0.1 | action=LOGIN_FAIL | result=FAILURE | desc=... | prev=<md5> | hash=<md5>

Integrity: MD5 hash chain. hash = MD5(entry content including prev), where prev is the
hash of the previous entry ("0"*32 for the first one). Changing an entry breaks its own
hash, deleting or inserting an entry breaks the link (prev) of the following entry.

The chain alone cannot detect removal of the *last* entries, so the hash of the last
entry and the number of entries are also kept in the database (table audit_anchor).
The anchor row is locked (SELECT ... FOR UPDATE) for every write, which also
serializes writers across processes.

The application offers no way to edit or delete entries, and logging cannot be disabled.
If an entry cannot be written, the exception propagates (fail closed).
"""
import hashlib
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from app.config import settings

GENESIS_HASH = "0" * 32
SUCCESS = "SUCCESS"
FAILURE = "FAILURE"
SEPARATOR = " | "
MAX_FIELD_LENGTH = 500

# Keys that must never end up in the log (passwords, session/CSRF tokens, OTPs, keys)
_FORBIDDEN_KEY_PARTS = ("password", "passwd", "token", "otp", "secret", "csrf", "cookie", "key")

# Human-readable names of event types - used by the log viewer filter
ACTIONS: dict[str, str] = {
    "LOGIN_OK": "Udane logowanie",
    "LOGIN_FAIL": "Nieudane logowanie",
    "LOCKOUT": "Blokada konta (limit prób)",
    "LOGIN_WHILE_LOCKED": "Logowanie na konto z blokadą czasową",
    "LOGIN_BLOCKED_ACCOUNT": "Logowanie na konto zablokowane przez admina",
    "LOGOUT": "Wylogowanie",
    "SESSION_EXPIRED": "Wygaśnięcie sesji",
    "SESSION_REVOKED_BLOCKED": "Zakończenie sesji zablokowanego konta",
    "CAPTCHA_FAIL": "Nieudana CAPTCHA (logowanie)",
    "BOT_HONEYPOT": "Wypełnione pole-pułapka (bot)",
    "HONEYTOKEN": "Użycie konta-pułapki",
    "CANARY_ERROR": "Błąd wywołania Canarytokens",
    "PASSWORD_CHANGE": "Zmiana hasła",
    "PASSWORD_CHANGE_FAIL": "Nieudana zmiana hasła",
    "PASSWORD_CHANGE_CAPTCHA_FAIL": "Nieudana CAPTCHA (zmiana hasła)",
    "USER_CREATE": "Utworzenie użytkownika",
    "USER_UPDATE": "Edycja użytkownika",
    "ROLE_CHANGE": "Zmiana roli",
    "USER_BLOCK": "Zablokowanie użytkownika",
    "USER_UNBLOCK": "Odblokowanie użytkownika",
    "PASSWORD_RESET": "Reset hasła przez admina",
    "USER_DELETE": "Usunięcie użytkownika",
    "SYSTEM_ACCOUNT_PROTECTED": "Próba operacji na koncie ADMIN",
    "SETTINGS_CHANGE": "Zmiana ustawień",
    "ACCESS_DENIED": "Odmowa dostępu",
    "CSRF_FAIL": "Niepoprawny token CSRF",
    "AUDIT_VIEW": "Przegląd dziennika",
    "AUDIT_EXPORT": "Eksport dziennika",
    "AUDIT_VERIFY": "Weryfikacja integralności",
    "ALERT": "Alert bezpieczeństwa",
    "NOTIFICATION_READ": "Odczytanie powiadomienia",
}


@dataclass
class AuditEntry:
    line_no: int
    ts: datetime
    user: str
    ip: str
    action: str
    result: str
    desc: str
    prev: str
    hash: str
    raw: str

    @property
    def content(self) -> str:
        """The hashed part of the line (everything before ' | hash=')."""
        return self.raw.rsplit(SEPARATOR + "hash=", 1)[0]


@dataclass
class IntegrityProblem:
    line_no: int | None
    kind: str  # MODIFIED | BROKEN_LINK | UNPARSEABLE | TRUNCATED | ANCHOR_MISMATCH
    message: str
    raw: str = ""


@dataclass
class VerificationResult:
    entry_count: int
    anchor_count: int
    problems: list[IntegrityProblem] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def log_path() -> Path:
    return Path(settings.audit_log_file)


def client_ip(request: Request | None) -> str:
    if request is None or request.client is None:
        return ""
    return request.client.host


def md5_hex(text: str) -> str:
    # Variant 6 requires MD5. It is used here only as a tamper-evidence checksum;
    # see README for why MD5 is considered obsolete.
    return hashlib.md5(text.encode("utf-8")).hexdigest()


def utc_timestamp(moment: datetime | None = None) -> str:
    moment = moment or datetime.now(timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u0085\u2028\u2029]")


def clean(value: object) -> str:
    """Neutralizes attacker-controlled input (log injection).

    Backslash is escaped first so the encoding stays unambiguous, then CR/LF/TAB become
    literal \\r \\n \\t, other control characters become \\xNN / \\uNNNN, and the field
    separator '|' is escaped. The result is a single line that cannot forge fields.
    """
    text = "" if value is None else str(value)
    text = text.replace("\\", "\\\\").replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    text = _CONTROL_RE.sub(lambda m: f"\\x{ord(m.group()):02x}" if ord(m.group()) < 256 else f"\\u{ord(m.group()):04x}", text)
    text = text.replace("|", "\\|")
    if len(text) > MAX_FIELD_LENGTH:
        text = text[:MAX_FIELD_LENGTH] + "…"
    return text


def _format_details(details: dict[str, object]) -> str:
    parts = []
    for key, value in details.items():
        if value is None:
            continue
        if any(bad in key.lower() for bad in _FORBIDDEN_KEY_PARTS):
            raise ValueError(f"Field '{key}' must not be written to the security log")
        parts.append(f"{key}={value}")
    return ", ".join(parts)


def build_content(ts: str, user: str, ip: str, action: str, result: str, desc: str, prev: str) -> str:
    return SEPARATOR.join([
        ts,
        f"user={clean(user) or '-'}",
        f"ip={clean(ip) or '-'}",
        f"action={clean(action)}",
        f"result={result}",
        f"desc={clean(desc)}",
        f"prev={prev}",
    ])


def _lock_anchor(db):
    """Returns the anchor row locked for update (creates it on first use)."""
    from app.models import AuditAnchor

    db.execute(insert(AuditAnchor).values(id=1, last_hash=GENESIS_HASH, entry_count=0).on_conflict_do_nothing())
    return db.scalar(select(AuditAnchor).where(AuditAnchor.id == 1).with_for_update())


def log_event(
    action: str,
    *,
    result: str = SUCCESS,
    user: str | None = None,
    ip: str | None = None,
    description: str = "",
    **details: object,
) -> str:
    """Appends one entry to the chained log and returns its hash.

    user  - who performed the action (for login events: the account being logged into)
    ip    - source address
    description + details - what happened; details are rendered as key=value
    """
    from app.db import SessionLocal

    if result not in (SUCCESS, FAILURE):
        raise ValueError("result must be SUCCESS or FAILURE")
    extra = _format_details(details)
    desc = f"{description} [{extra}]" if description and extra else (description or extra)
    ts = utc_timestamp()

    path = log_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with SessionLocal() as db:
        anchor = _lock_anchor(db)
        content = build_content(ts, user or "", ip or "", action, result, desc, anchor.last_hash)
        entry_hash = md5_hex(content)
        with path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(f"{content}{SEPARATOR}hash={entry_hash}\n")
            fh.flush()
            os.fsync(fh.fileno())
        anchor.last_hash = entry_hash
        anchor.entry_count += 1
        anchor.updated_at = datetime.now(timezone.utc)
        db.commit()

    if action in DETECTION_TRIGGERS:
        from app.security import detection

        detection.evaluate(action, user or "")
    return entry_hash


# Events that can fire a detection rule (ALERT itself is not here - no recursion)
DETECTION_TRIGGERS = {"LOGIN_FAIL", "LOCKOUT", "LOGIN_WHILE_LOCKED", "LOGIN_BLOCKED_ACCOUNT"}


# --- Reading and verification -----------------------------------------------------

_FIELDS = ("user", "ip", "action", "result", "desc", "prev", "hash")


def parse_line(line_no: int, raw: str) -> AuditEntry | None:
    # A literal '|' inside a value is always escaped as '\|', so " | " occurs only as a separator
    parts = raw.split(SEPARATOR)
    if len(parts) != 1 + len(_FIELDS):
        return None
    try:
        ts = datetime.strptime(parts[0], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    values = {}
    for name, part in zip(_FIELDS, parts[1:]):
        key, sep, value = part.partition("=")
        if key != name or not sep:
            return None
        values[name] = value
    return AuditEntry(line_no=line_no, ts=ts, raw=raw, **values)


def read_lines() -> list[str]:
    path = log_path()
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8")
    # CR is never part of an entry (clean() escapes it), so CRLF line endings
    # introduced by a text editor are tolerated
    lines = text.replace("\r\n", "\n").split("\n")
    if lines and lines[-1] == "":
        lines.pop()  # trailing newline after the last entry
    return lines


def read_entries() -> list[AuditEntry]:
    """All parseable entries, oldest first."""
    entries = []
    for no, raw in enumerate(read_lines(), start=1):
        entry = parse_line(no, raw)
        if entry is not None:
            entries.append(entry)
    return entries


def verify_chain() -> VerificationResult:
    """Recomputes the whole chain and compares its end with the anchor in the database."""
    from app.db import SessionLocal
    from app.models import AuditAnchor

    with SessionLocal() as db:
        anchor = db.get(AuditAnchor, 1)
        anchor_hash = anchor.last_hash if anchor else GENESIS_HASH
        anchor_count = anchor.entry_count if anchor else 0

    lines = read_lines()
    result = VerificationResult(entry_count=len(lines), anchor_count=anchor_count)
    expected_prev: str | None = GENESIS_HASH
    last_hash = GENESIS_HASH

    for no, raw in enumerate(lines, start=1):
        entry = parse_line(no, raw)
        if entry is None:
            result.problems.append(IntegrityProblem(no, "UNPARSEABLE", "Wpis ma niepoprawny format (uszkodzony lub dopisany ręcznie).", raw))
            match = re.search(r"hash=([0-9a-f]{32})$", raw)
            expected_prev = match.group(1) if match else None
            last_hash = expected_prev or last_hash
            continue
        if md5_hex(entry.content) != entry.hash:
            result.problems.append(IntegrityProblem(no, "MODIFIED", "Treść wpisu została zmieniona (skrót MD5 nie zgadza się z treścią).", raw))
        if expected_prev is not None and entry.prev != expected_prev:
            result.problems.append(IntegrityProblem(
                no, "BROKEN_LINK",
                "Przerwany łańcuch: pole prev nie zgadza się ze skrótem poprzedniego wpisu – "
                "wpis(y) przed tą linią usunięto, wstawiono lub zmieniono ich kolejność.", raw))
        expected_prev = entry.hash
        last_hash = entry.hash

    if len(lines) < anchor_count:
        result.problems.append(IntegrityProblem(
            None, "TRUNCATED",
            f"Brakuje wpisów na końcu dziennika: w pliku jest {len(lines)}, a według kotwicy w bazie powinno być {anchor_count}."))
    elif len(lines) != anchor_count or last_hash != anchor_hash:
        result.problems.append(IntegrityProblem(
            None, "ANCHOR_MISMATCH",
            f"Koniec dziennika nie zgadza się z kotwicą w bazie (wpisy w pliku: {len(lines)}, w kotwicy: {anchor_count}; "
            f"ostatni skrót w pliku: {last_hash}, w kotwicy: {anchor_hash})."))
    return result
