"""Module 3 (variant 6) - security log with an MD5 chain, log viewer, detection rules, notifications."""
import re
from pathlib import Path

from app import rbac
from app.config import settings
from app.models import Notification, Role
from app.security import audit

from .conftest import PASSWORD, csrf_from, login

WRONG = "zle haslo zle haslo zle"


def _log_path() -> Path:
    return Path(settings.audit_log_file)


def _lines() -> list[str]:
    return audit.read_lines()


def _actions() -> list[str]:
    return [e.action for e in audit.read_entries()]


def _write_lines(lines: list[str]) -> None:
    _log_path().write_text("".join(line + "\n" for line in lines), encoding="utf-8")


def _kinds(result: audit.VerificationResult) -> set[str]:
    return {p.kind for p in result.problems}


# --- MD5 chain and integrity verification ------------------------------------------

def test_entry_format_and_chain():
    h1 = audit.log_event("LOGIN_OK", user="jan", ip="10.0.0.1", description="Zalogowano")
    h2 = audit.log_event("LOGOUT", user="jan", ip="10.0.0.1", description="Wylogowano")
    first, second = audit.read_entries()
    assert re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z \| user=jan \| ip=10\.0\.0\.1 \| action=LOGIN_OK \| "
                    r"result=SUCCESS \| desc=Zalogowano \| prev=0{32} \| hash=[0-9a-f]{32}$", first.raw)
    assert first.hash == h1 == audit.md5_hex(first.content)
    assert second.prev == h1 and second.hash == h2
    assert audit.verify_chain().ok


def test_modified_entry_detected_with_line_number():
    for i in range(4):
        audit.log_event("LOGIN_FAIL", result=audit.FAILURE, user=f"u{i}", ip="1.1.1.1")
    lines = _lines()
    lines[1] = lines[1].replace("user=u1", "user=ktos")
    _write_lines(lines)
    result = audit.verify_chain()
    assert not result.ok
    assert [(p.line_no, p.kind) for p in result.problems] == [(2, "MODIFIED")]


def test_deleted_entry_detected():
    for i in range(4):
        audit.log_event("LOGIN_FAIL", result=audit.FAILURE, user=f"u{i}", ip="1.1.1.1")
    lines = _lines()
    del lines[1]
    _write_lines(lines)
    result = audit.verify_chain()
    assert (2, "BROKEN_LINK") in [(p.line_no, p.kind) for p in result.problems]
    assert "ANCHOR_MISMATCH" in _kinds(result) or "TRUNCATED" in _kinds(result)


def test_truncated_tail_detected_by_anchor():
    for i in range(3):
        audit.log_event("LOGIN_OK", user=f"u{i}", ip="1.1.1.1")
    _write_lines(_lines()[:-1])
    result = audit.verify_chain()
    assert _kinds(result) == {"TRUNCATED"}


def test_recomputed_chain_still_detected_by_anchor():
    """An attacker who edits an entry and recomputes all MD5 hashes is caught by the anchor in the DB."""
    for i in range(3):
        audit.log_event("LOGIN_OK", user=f"u{i}", ip="1.1.1.1")
    entries = audit.read_entries()
    prev, forged = audit.GENESIS_HASH, []
    for e in entries:
        user = "inny" if e.line_no == 2 else e.user
        content = audit.build_content(audit.utc_timestamp(e.ts), user, e.ip, e.action, e.result, e.desc, prev)
        prev = audit.md5_hex(content)
        forged.append(f"{content} | hash={prev}")
    _write_lines(forged)
    assert _kinds(audit.verify_chain()) == {"ANCHOR_MISMATCH"}


# --- Log injection and sensitive data ----------------------------------------------

def test_log_injection_is_neutralized(client):
    forged = "x\n2026-01-01T00:00:00.000000Z | user=ADMIN | ip=1.1.1.1 | action=LOGIN_OK"
    login(client, forged, WRONG)
    lines = _lines()
    assert len(lines) == 1
    entry = audit.read_entries()[0]
    assert entry.action == "LOGIN_FAIL"
    assert "\\n" in entry.user and "\\|" in entry.user
    assert audit.verify_chain().ok


def test_passwords_and_session_tokens_are_not_logged(client, make_user):
    make_user("jan", rbac.ROLE_READER)
    login(client, "jan", WRONG)
    r = login(client, "jan")
    text = _log_path().read_text(encoding="utf-8")
    assert WRONG not in text and PASSWORD not in text
    assert r.cookies.get("session") not in text


def test_forbidden_detail_keys_rejected():
    import pytest

    with pytest.raises(ValueError):
        audit.log_event("LOGIN_FAIL", result=audit.FAILURE, user="jan", password="tajne")


# --- Registered events --------------------------------------------------------------

def test_login_logout_and_password_change_events(client, make_user):
    make_user("jan", rbac.ROLE_READER)
    login(client, "jan", WRONG)
    login(client, "jan")
    token = csrf_from(client)
    client.post("/account/change-password", data={
        "old_password": "zle", "new_password": "x", "new_password_repeat": "y",
        "csrf_token": token, "cf-turnstile-response": "test-turnstile-token"})
    client.post("/logout", data={"csrf_token": token})
    entries = audit.read_entries()
    assert [e.action for e in entries] == ["LOGIN_FAIL", "LOGIN_OK", "PASSWORD_CHANGE_FAIL", "LOGOUT"]
    assert entries[0].result == "FAILURE" and "Niepoprawne hasło" in entries[0].desc
    assert "Stare hasło jest niepoprawne" in entries[2].desc
    assert all(e.ip == "testclient" for e in entries)


def test_admin_actions_are_logged(client, db, admin, make_user):
    target = make_user("jan", rbac.ROLE_READER)
    login(client, "ADMIN")
    token = csrf_from(client, "/admin/users")
    auditor_role = db.query(Role).filter_by(name=rbac.ROLE_AUDITOR).one()
    client.post("/admin/users/new", data={"login": "nowy", "first_name": "A", "last_name": "B",
                                          "email": "n@example.com", "role_id": auditor_role.id, "csrf_token": token})
    client.post(f"/admin/users/{target.id}/edit", data={"first_name": "Jan", "last_name": "Test",
                                                        "email": "jan@example.com", "role_id": auditor_role.id,
                                                        "csrf_token": token})
    client.post(f"/admin/users/{target.id}/block", data={"csrf_token": token})
    client.post(f"/admin/users/{target.id}/unblock", data={"csrf_token": token})
    otp_page = client.post(f"/admin/users/{target.id}/reset-password", data={"csrf_token": token}).text
    otp = re.search(r'class="otp"[^>]*>\s*([^<\s]+)', otp_page).group(1)
    client.post(f"/admin/users/{target.id}/delete", data={"csrf_token": token})
    client.post(f"/admin/users/{admin.id}/delete", data={"csrf_token": token})  # system account - refused
    client.post("/admin/settings", data={"password_max_age_days": 0, "session_idle_minutes": 30,
                                         "password_history_count": 5, "max_failed_logins": 5, "csrf_token": token})
    entries = audit.read_entries()
    actions = [e.action for e in entries]
    for expected in ("USER_CREATE", "ROLE_CHANGE", "USER_BLOCK", "USER_UNBLOCK", "PASSWORD_RESET", "USER_DELETE",
                     "SYSTEM_ACCOUNT_PROTECTED", "SETTINGS_CHANGE"):
        assert expected in actions, expected
    role_change = next(e for e in entries if e.action == "ROLE_CHANGE")
    assert role_change.user == "ADMIN" and "Czytelnik → Audytor" in role_change.desc
    settings_change = next(e for e in entries if e.action == "SETTINGS_CHANGE")
    assert "session_idle_minutes: 15→30" in settings_change.desc
    # The one-time password shown to the admin is never logged
    assert otp not in _log_path().read_text(encoding="utf-8")


def test_access_denied_is_logged(client, make_user):
    make_user("czytelnik", rbac.ROLE_READER)
    login(client, "czytelnik")
    assert client.get("/admin/audit").status_code == 403
    denied = audit.read_entries()[-1]
    assert denied.action == "ACCESS_DENIED" and denied.user == "czytelnik"
    assert "/admin/audit" in denied.desc and "permission=audit:read" in denied.desc


# --- Detection rules and notifications ---------------------------------------------

def _notifications(db) -> list[Notification]:
    db.expire_all()
    return db.query(Notification).order_by(Notification.id).all()


def test_rule_r1_five_failed_logins(client, db, make_user):
    make_user("jan", rbac.ROLE_READER)
    for _ in range(4):
        login(client, "jan", WRONG)
    assert "ALERT" not in _actions()
    login(client, "jan", WRONG)  # 5th failure (= LOCKOUT with the default limit)
    alerts = [e for e in audit.read_entries() if e.action == "ALERT"]
    assert len(alerts) == 1 and alerts[0].desc.startswith("R1: ") and alerts[0].user == "jan"
    notes = _notifications(db)
    assert [n.rule for n in notes] == ["R1"] and notes[0].target_login == "jan"


def test_rule_r1_counts_unknown_accounts(client, db):
    for _ in range(5):
        login(client, "nieistnieje", WRONG)
    assert [n.rule for n in _notifications(db)] == ["R1"]


def test_rule_r2_admin_blocked_account(client, db, make_user):
    make_user("jan", rbac.ROLE_READER, is_blocked=True)
    for _ in range(2):
        login(client, "jan")
    assert _notifications(db) == []
    login(client, "jan")
    assert _actions().count("LOGIN_BLOCKED_ACCOUNT") == 3
    assert [n.rule for n in _notifications(db)] == ["R2"]
    login(client, "jan")  # 4th attempt within the window - no duplicate alert
    assert [n.rule for n in _notifications(db)] == ["R2"]


def test_rule_r2_temporary_lockout(client, db, make_user):
    from app.models import AppSettings

    make_user("jan", rbac.ROLE_READER)
    s = db.get(AppSettings, 1) or AppSettings(id=1)
    s.max_failed_logins = 2
    db.add(s)
    db.commit()
    login(client, "jan", WRONG)
    login(client, "jan", WRONG)  # LOCKOUT
    for _ in range(3):
        assert login(client, "jan").status_code == 429  # LOGIN_WHILE_LOCKED
    assert _actions().count("LOGIN_WHILE_LOCKED") == 3
    # 5 failures in total also trigger R1
    assert sorted(n.rule for n in _notifications(db)) == ["R1", "R2"]


def test_notifications_bell_and_mark_read(client, db, admin, make_user):
    make_user("jan", rbac.ROLE_READER, is_blocked=True)
    for _ in range(3):
        login(client, "jan")
    login(client, "ADMIN")
    page = client.get("/notifications")
    assert page.status_code == 200 and "[R2]" in page.text
    assert 'class="count">1<' in client.get("/").text
    token = csrf_from(client, "/notifications")
    client.post("/notifications/read-all", data={"csrf_token": token})
    assert all(n.read_at is not None for n in _notifications(db))
    assert "NOTIFICATION_READ" in _actions()
    assert 'class="count"' not in client.get("/").text


def test_reader_has_no_notifications(client, make_user):
    make_user("czytelnik", rbac.ROLE_READER)
    login(client, "czytelnik")
    assert "/notifications" not in client.get("/").text
    assert client.get("/notifications").status_code == 403


# --- Log viewer: filters, export, verification, roles ------------------------------

def test_viewer_filters(client, admin, make_user):
    make_user("jan", rbac.ROLE_READER)
    login(client, "jan", WRONG)
    login(client, "ADMIN")
    r = client.get("/admin/audit", params={"user": "jan", "action": "LOGIN_FAIL"})
    assert r.status_code == 200
    assert "Znaleziono wpisów: <strong>1</strong>" in r.text
    r = client.get("/admin/audit", params={"action": "LOGIN_OK"})
    assert "Znaleziono wpisów: <strong>1</strong>" in r.text  # ADMIN login only
    assert _actions()[-1] == "AUDIT_VIEW"


def test_export_csv_and_txt(client, admin):
    login(client, "ADMIN")
    r = client.get("/admin/audit/export", params={"format": "csv", "action": "LOGIN_OK"})
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    text = r.content.decode("utf-8-sig")
    assert text.splitlines()[0].startswith("linia;czas_utc;uzytkownik")
    assert "LOGIN_OK" in text
    r = client.get("/admin/audit/export", params={"format": "txt"})
    raw = r.text.splitlines()
    assert raw and all(audit.parse_line(1, line) for line in raw)
    exports = [e for e in audit.read_entries() if e.action == "AUDIT_EXPORT"]
    assert len(exports) == 2


def test_csv_formula_injection_escaped(client, admin):
    login(client, "=HYPERLINK(1)", WRONG)
    login(client, "ADMIN")
    text = client.get("/admin/audit/export", params={"format": "csv"}).content.decode("utf-8-sig")
    assert ";'=HYPERLINK(1);" in text


def test_admin_verify_ok_and_tampered(client, admin):
    login(client, "ADMIN")
    token = csrf_from(client, "/admin/audit")
    r = client.post("/admin/audit/verify", data={"csrf_token": token})
    assert r.status_code == 200 and "Dziennik nienaruszony" in r.text
    lines = _lines()
    lines[0] = lines[0].replace("action=LOGIN_OK", "action=LOGOUT")
    _write_lines(lines)
    r = client.post("/admin/audit/verify", data={"csrf_token": token})
    assert "Wykryto ingerencję" in r.text and "MODIFIED" in r.text
    verify_entries = [e for e in audit.read_entries() if e.action == "AUDIT_VERIFY"]
    assert [e.result for e in verify_entries] == ["SUCCESS", "FAILURE"]


def test_auditor_can_read_and_export_but_not_verify_or_change_settings(client, make_user):
    make_user("audytor", rbac.ROLE_AUDITOR)
    login(client, "audytor")
    page = client.get("/admin/audit")
    assert page.status_code == 200
    assert "Weryfikuj integralność" not in page.text and "Tryb tylko do odczytu" in page.text
    assert client.get("/admin/audit/export", params={"format": "csv"}).status_code == 200
    token = csrf_from(client, "/admin/audit")
    assert client.post("/admin/audit/verify", data={"csrf_token": token}).status_code == 403
    assert client.get("/admin/settings").status_code == 403
    denied = [e for e in audit.read_entries() if e.action == "ACCESS_DENIED"]
    assert len(denied) == 2


def test_no_endpoints_modify_the_log():
    from app.main import app

    for route in app.routes:
        path = getattr(route, "path", "")
        if path.startswith("/admin/audit"):
            assert route.methods <= {"GET", "POST", "HEAD"}
            if "POST" in route.methods:
                assert path == "/admin/audit/verify"
