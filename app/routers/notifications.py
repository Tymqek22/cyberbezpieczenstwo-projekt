"""In-app notifications about security alerts (variant 6 alert channel)."""
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import rbac
from app.db import SessionLocal, get_db
from app.deps import AuthContext, require_permission, verify_csrf
from app.models import Notification
from app.security.audit import SUCCESS, client_ip, log_event
from app.templating import templates

router = APIRouter(prefix="/notifications")
can_read = require_permission(rbac.NOTIFICATIONS_READ)


def unread_count() -> int:
    """Used by base.html for the bell badge."""
    with SessionLocal() as db:
        return db.scalar(select(func.count()).select_from(Notification).where(Notification.read_at.is_(None))) or 0


templates.env.globals["unread_notifications"] = unread_count


@router.get("")
def notifications_list(request: Request, ctx: AuthContext = Depends(can_read), db: Session = Depends(get_db)):
    items = db.scalars(
        select(Notification).order_by(Notification.read_at.is_not(None), Notification.created_at.desc()).limit(200)
    ).all()
    return templates.TemplateResponse(request, "notifications.html", {"ctx": ctx, "items": items})


def _mark_read(db: Session, items: list[Notification], ctx: AuthContext, request: Request) -> None:
    now = datetime.now(timezone.utc)
    for n in items:
        n.read_at = now
        n.read_by_id = ctx.user.id
    db.commit()
    if items:
        log_event("NOTIFICATION_READ", result=SUCCESS, user=ctx.user.login, ip=client_ip(request),
                  description="Oznaczono powiadomienia jako przeczytane",
                  ids=",".join(str(n.id) for n in items))


@router.post("/{notification_id}/read", dependencies=[Depends(verify_csrf)])
def notification_read(
    request: Request, notification_id: int, ctx: AuthContext = Depends(can_read), db: Session = Depends(get_db)
):
    n = db.get(Notification, notification_id)
    if n is None:
        raise HTTPException(404, "Nie znaleziono powiadomienia")
    if n.read_at is None:
        _mark_read(db, [n], ctx, request)
    return RedirectResponse("/notifications", status_code=303)


@router.post("/read-all", dependencies=[Depends(verify_csrf)])
def notifications_read_all(request: Request, ctx: AuthContext = Depends(can_read), db: Session = Depends(get_db)):
    items = list(db.scalars(select(Notification).where(Notification.read_at.is_(None))))
    _mark_read(db, items, ctx, request)
    return RedirectResponse("/notifications", status_code=303)
