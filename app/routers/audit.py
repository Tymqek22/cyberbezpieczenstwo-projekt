"""Security log viewer (module 3): list with filters, export, integrity verification.

Administrator: read, export, verify. Auditor: read and export only.
There are deliberately no endpoints that edit or delete log entries, and every
operation on the log is itself logged.
"""
import csv
import io
from dataclasses import dataclass
from datetime import date, datetime, timezone

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response

from app import rbac
from app.deps import AuthContext, require_permission, verify_csrf
from app.security import audit
from app.security.audit import FAILURE, SUCCESS, client_ip, log_event
from app.templating import templates

router = APIRouter(prefix="/admin/audit")

PAGE_SIZE = 100
can_read = require_permission(rbac.AUDIT_READ)
can_export = require_permission(rbac.AUDIT_EXPORT)
can_verify = require_permission(rbac.AUDIT_VERIFY)


@dataclass
class Filters:
    user: str = ""
    date_from: date | None = None
    date_to: date | None = None
    action: str = ""
    result: str = ""

    def matches(self, e: audit.AuditEntry) -> bool:
        if self.user and self.user.lower() not in e.user.lower():
            return False
        if self.date_from and e.ts.date() < self.date_from:
            return False
        if self.date_to and e.ts.date() > self.date_to:
            return False
        if self.action and e.action != self.action:
            return False
        if self.result and e.result != self.result:
            return False
        return True

    def describe(self) -> str:
        parts = [f"{k}={v}" for k, v in vars(self).items() if v]
        return ", ".join(parts) or "brak"

    def query_string(self) -> str:
        from urllib.parse import urlencode

        return urlencode({k: (v.isoformat() if isinstance(v, date) else v) for k, v in vars(self).items() if v})


def _parse_date(value: str) -> date | None:
    try:
        return date.fromisoformat(value) if value else None
    except ValueError:
        return None


def get_filters(
    user: str = Query(""),
    date_from: str = Query(""),
    date_to: str = Query(""),
    action: str = Query(""),
    result: str = Query(""),
) -> Filters:
    return Filters(
        user=user.strip()[:64],
        date_from=_parse_date(date_from),
        date_to=_parse_date(date_to),
        action=action if action in audit.ACTIONS else "",
        result=result if result in (SUCCESS, FAILURE) else "",
    )


def _filtered(filters: Filters) -> list[audit.AuditEntry]:
    """Matching entries, newest first."""
    return [e for e in reversed(audit.read_entries()) if filters.matches(e)]


@router.get("")
def audit_list(
    request: Request,
    page: int = Query(1, ge=1),
    filters: Filters = Depends(get_filters),
    ctx: AuthContext = Depends(can_read),
):
    log_event("AUDIT_VIEW", result=SUCCESS, user=ctx.user.login, ip=client_ip(request),
              description="Przegląd dziennika zdarzeń", filters=filters.describe(), page=page)
    entries = _filtered(filters)
    pages = max(1, -(-len(entries) // PAGE_SIZE))
    page = min(page, pages)
    return templates.TemplateResponse(request, "admin/audit.html", {
        "ctx": ctx,
        "entries": entries[(page - 1) * PAGE_SIZE: page * PAGE_SIZE],
        "total": len(entries),
        "page": page,
        "pages": pages,
        "f": filters,
        "qs": filters.query_string(),
        "actions": audit.ACTIONS,
        "verification": None,
    })


def _csv_safe(value: str) -> str:
    # CSV/formula injection: a cell starting with = + - @ would be run as a formula by Excel
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


@router.get("/export")
def audit_export(
    request: Request,
    format: str = Query("csv", pattern="^(csv|txt)$"),
    filters: Filters = Depends(get_filters),
    ctx: AuthContext = Depends(can_export),
):
    entries = list(reversed(_filtered(filters)))  # chronological order in the file
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if format == "txt":
        # Raw lines including prev/hash - the chain can be re-checked outside the application
        body = "".join(e.raw + "\n" for e in entries).encode("utf-8")
        media_type = "text/plain; charset=utf-8"
    else:
        buf = io.StringIO()
        writer = csv.writer(buf, delimiter=";")
        writer.writerow(["linia", "czas_utc", "uzytkownik", "ip", "akcja", "wynik", "opis", "hash"])
        for e in entries:
            writer.writerow([e.line_no, audit.utc_timestamp(e.ts), _csv_safe(e.user), _csv_safe(e.ip),
                             e.action, e.result, _csv_safe(e.desc), e.hash])
        body = buf.getvalue().encode("utf-8-sig")  # BOM so Excel detects UTF-8
        media_type = "text/csv; charset=utf-8"

    log_event("AUDIT_EXPORT", result=SUCCESS, user=ctx.user.login, ip=client_ip(request),
              description=f"Eksport dziennika do {format.upper()}", entries=len(entries), filters=filters.describe())
    return Response(body, media_type=media_type,
                    headers={"Content-Disposition": f'attachment; filename="audit_{stamp}.{format}"'})


@router.post("/verify", dependencies=[Depends(verify_csrf)])
def audit_verify(request: Request, ctx: AuthContext = Depends(can_verify)):
    verification = audit.verify_chain()
    if verification.ok:
        summary = f"Dziennik nienaruszony ({verification.entry_count} wpisów)"
    else:
        lines = sorted({p.line_no for p in verification.problems if p.line_no})
        kinds = sorted({p.kind for p in verification.problems})
        summary = f"Wykryto ingerencję: {', '.join(kinds)}; linie: {', '.join(map(str, lines)) or '-'}"
    log_event("AUDIT_VERIFY", result=SUCCESS if verification.ok else FAILURE, user=ctx.user.login,
              ip=client_ip(request), description=summary)
    return templates.TemplateResponse(request, "admin/audit_verify.html", {"ctx": ctx, "v": verification})
