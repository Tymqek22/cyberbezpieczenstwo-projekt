"""Detection rules (module 3) - a tiny SIEM working on the security log.

R1 (required by the assignment): >= 5 failed logins on one account within 5 minutes.
R2 (variant 6): >= 3 login attempts on a blocked account within 10 minutes - "blocked"
    means both the temporary lockout (locked_until) and a block set by the administrator.

When a rule fires, an ALERT entry goes to the log and an in-app notification is created
(variant 6 alert channel). The same rule does not fire again for the same account while
an earlier ALERT is still inside the rule's window.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from app.security import audit


@dataclass(frozen=True)
class Rule:
    code: str
    title: str
    actions: frozenset[str]
    threshold: int
    window: timedelta


# With the default limit (5) the 5th failed attempt is logged as LOCKOUT, so it counts as a failure too.
R1 = Rule(
    "R1",
    "Co najmniej 5 nieudanych logowań na jedno konto w ciągu 5 minut",
    frozenset({"LOGIN_FAIL", "LOCKOUT", "LOGIN_WHILE_LOCKED", "LOGIN_BLOCKED_ACCOUNT"}),
    threshold=5,
    window=timedelta(minutes=5),
)
R2 = Rule(
    "R2",
    "Co najmniej 3 próby logowania na zablokowane konto w ciągu 10 minut",
    frozenset({"LOGIN_WHILE_LOCKED", "LOGIN_BLOCKED_ACCOUNT"}),
    threshold=3,
    window=timedelta(minutes=10),
)
RULES = (R1, R2)


def _recent_entries(since: datetime) -> list[audit.AuditEntry]:
    """Entries newer than `since`, newest first (reads the log from the end)."""
    recent = []
    for entry in reversed(audit.read_entries()):
        if entry.ts < since:
            break
        recent.append(entry)
    return recent


def _alert_marker(rule: Rule) -> str:
    return f"{rule.code}: "


def evaluate(action: str, login: str) -> list[Rule]:
    """Checks the rules affected by a just-logged event. Returns the rules that fired."""
    rules = [r for r in RULES if action in r.actions]
    if not rules or not login:
        return []
    now = datetime.now(timezone.utc)
    entries = _recent_entries(now - max(r.window for r in rules))
    target = audit.clean(login).lower()  # the log stores the cleaned value

    fired = []
    for rule in rules:
        since = now - rule.window
        window_entries = [e for e in entries if e.ts >= since and e.user.lower() == target]
        hits = [e for e in window_entries if e.action in rule.actions]
        already_alerted = any(
            e.action == "ALERT" and e.desc.startswith(_alert_marker(rule)) for e in window_entries
        )
        if len(hits) >= rule.threshold and not already_alerted:
            _raise_alert(rule, login, hits)
            fired.append(rule)
    return fired


def _raise_alert(rule: Rule, login: str, hits: list[audit.AuditEntry]) -> None:
    from app.db import SessionLocal
    from app.models import Notification

    ips = sorted({e.ip for e in hits})
    first, last = hits[-1].ts, hits[0].ts
    message = (
        f"Konto „{login}”: {len(hits)} zdarzeń w oknie {int(rule.window.total_seconds() // 60)} min "
        f"(od {first:%H:%M:%S} do {last:%H:%M:%S} UTC), adresy IP: {', '.join(ips)}. "
        f"Linie dziennika: {', '.join(str(e.line_no) for e in reversed(hits))}."
    )
    audit.log_event(
        "ALERT",
        result=audit.FAILURE,
        user=login,
        ip=hits[0].ip,
        description=f"{_alert_marker(rule)}{rule.title}",
        count=len(hits),
    )
    with SessionLocal() as db:
        db.add(Notification(rule=rule.code, title=f"[{rule.code}] {rule.title}", message=message, target_login=login))
        db.commit()
