# Moduł 1 – Identyfikacja, uwierzytelnianie i autoryzacja (wariant 9)

FastAPI + Jinja2 (SSR) · PostgreSQL + SQLAlchemy 2 + Alembic · Argon2id · sesje po stronie serwera · RBAC.

**Wariant 9:** min. długość hasła 15 · reguła (włączana przez admina): hasło nie może być datą ani zawierać
roku 1950–2030 · 8 użytkowników testowych · role: Administrator, Audytor, Redaktor, Czytelnik ·
hasło jednorazowe: 12 znaków bez znaków mylących (0/O/o, 1/l/I), ważne 24 h.

## Uruchomienie

Wymagania: Python 3.12, pipenv, Docker Desktop.

```bash
pipenv install --dev                    # zależności z Pipfile.lock
docker compose up -d                    # PostgreSQL 16 na porcie 5433 (baza authapp)
pipenv run alembic upgrade head         # schemat bazy
pipenv run python -m scripts.seed       # role, uprawnienia, ADMIN + 8 kont testowych (wypisuje hasła jednorazowe)
pipenv run uvicorn app.main:app --reload
```

Aplikacja: http://127.0.0.1:8000 · Testy: `pipenv run pytest` (testcontainers uruchamia na czas testów osobny kontener PostgreSQL – wymaga działającego Dockera)

Konfiguracja przez zmienne środowiskowe lub plik `.env`: `DATABASE_URL`, `COOKIE_SECURE` oraz zmienne
modułu 2 (patrz niżej). `python -m scripts.seed --reset-otp` generuje nowe hasła jednorazowe dla kont z seeda.

## Konta testowe

| Login | Rola |
|---|---|
| ADMIN (konto systemowe – nie można go usunąć, zablokować ani zmienić mu roli) | Administrator |
| audytor1, audytor2 | Audytor |
| redaktor1, redaktor2, redaktor3 | Redaktor |
| czytelnik1, czytelnik2, czytelnik3 | Czytelnik |

Każde konto startuje z hasłem jednorazowym – przy pierwszym logowaniu wymuszana jest zmiana hasła.

## Macierz uprawnień (`app/rbac.py`)

| Uprawnienie | Administrator | Audytor | Redaktor | Czytelnik |
|---|---|---|---|---|
| articles:read | ✔ | ✔ | ✔ | ✔ |
| articles:create / edit / delete | ✔ | – | ✔ | – |
| users:read | ✔ | ✔ | – | – |
| users:manage | ✔ | – | – | – |
| settings:manage | ✔ | – | – | – |
| audit:read (moduł 3) | ✔ | ✔ | – | – |
| audit:export (moduł 3) | ✔ | ✔ | – | – |
| audit:verify (moduł 3) | ✔ | – | – | – |
| notifications:read (moduł 3) | ✔ | ✔ | – | – |

## Struktura

```
app/
  config.py           ustawienia + stałe wariantu
  models.py           User, Role, Permission, PasswordHistory, UserSession, AppSettings, Article
  rbac.py             uprawnienia i role
  deps.py             uwierzytelnienie, wymuszona zmiana hasła, require_permission, CSRF
  security/
    passwords.py      Argon2id (argon2-cffi)
    policy.py         polityka haseł (długość, blocklista, historia, reguła dat)
    otp.py            hasło jednorazowe
    sessions.py       sesje (token w cookie HttpOnly, w bazie SHA-256), idle timeout
  routers/            auth, account, admin, articles
  templates/, static/
  security/
    captcha.py        weryfikacja tokenu Cloudflare Turnstile (siteverify)
    lockout.py        blokada konta po N błędnych logowaniach (15 min)
    honeytoken.py     alert Canarytokens przy użyciu konta-pułapki
    audit.py          dziennik zdarzeń z łańcuchem MD5 (logs/audit.log) – moduł 3
    detection.py      reguły detekcji R1/R2 i alerty – moduł 3
data/common_passwords.txt   lista zakazanych haseł (SecLists, 100k NCSC)
scripts/seed.py
scripts/bot_attack.py       skrypt testowy modułu 2 (tylko własna aplikacja)
tests/
```

---

# Moduł 2 – Zabezpieczenia przed botami, ruchem automatycznym i wyciekiem danych

Rozbudowa modułu 1 o ochronę logowania przed ruchem automatycznym. Zadanie dodatkowe
(limit prób z jednego adresu IP) nie wchodzi w zakres.

## Wdrożone elementy

| Wymaganie | Realizacja |
|---|---|
| Limit błędnych logowań | Licznik `users.failed_login_count`; po `AppSettings.max_failed_logins` (ustawia admin w `/admin/settings`, domyślnie 5) konto jest blokowane na 15 min (`users.locked_until`). Ekran logowania pokazuje pozostały czas z odliczaniem (`static/lockout.js`). Podczas blokady hasło nie jest sprawdzane (brak wyroczni hasła). Udane logowanie zeruje licznik. |
| CAPTCHA przy logowaniu | Cloudflare Turnstile. Token jednorazowy, ważny 300 s, weryfikowany po stronie serwera (`siteverify`). Nieudana CAPTCHA nie podbija licznika blokady. |
| CAPTCHA przy zmianie hasła | Turnstile w formularzu `/account/change-password`; żądanie bez poprawnego tokenu jest odrzucane (400) przed sprawdzeniem starego hasła. |
| Pułapka na boty (honeypot) | Ukryte pole `website` (schowane CSS-em, `tabindex="-1"`, `aria-hidden`). Jego wypełnienie → ogólny błąd 401 i wpis `BOT_HONEYPOT`; licznik konta bez zmian. |
| Canarytoken 1 – konto-pułapka | Konto `backup_admin` (`is_honeytoken`), dane „wyciekają” w komentarzu HTML na stronie logowania. Każda próba logowania → ogólny błąd + wpis `HONEYTOKEN` + wywołanie URL tokenu Canarytokens (alert e-mail). |
| Canarytoken 2 – klucze AWS | Plik-przynęta z kluczami AWS wygenerowanymi na canarytokens.org (patrz niżej). |
| Log zdarzeń | Od modułu 3: `logs/audit.log` z łańcuchem MD5 – patrz sekcja „Moduł 3”. |

Kolejność sprawdzeń przy logowaniu: honeypot → konto-pułapka (alert) → CAPTCHA → blokada konta → hasło.

## Konfiguracja (`.env`)

```bash
# Cloudflare Turnstile (dash.cloudflare.com → Turnstile → Add widget).
# Puste = oficjalne klucze testowe "always passes":
#   site 1x00000000000000000000AA / secret 1x0000000000000000000000000000000AA
TURNSTILE_SITE_KEY=
TURNSTILE_SECRET_KEY=
# Canarytokens.org "Web bug / URL token" dla konta-pułapki backup_admin
CANARY_ACCOUNT_URL=
AUDIT_LOG_FILE=logs/audit.log   # moduł 3 (dawne SECURITY_LOG_FILE nie jest już używane)
```

Bez skonfigurowanych kluczy aplikacja używa testowych kluczy Turnstile (widget zawsze przechodzi) –
wygodne do testów, ale do zrzutów ekranu z realnym wyzwaniem ustaw własne klucze z panelu Cloudflare.

## Canarytokens – konfiguracja ręczna

1. **Konto-pułapka:** na canarytokens.org utwórz token *Web bug / URL*, wklej jego URL do `CANARY_ACCOUNT_URL`.
   Alert uruchamia każda próba logowania na `backup_admin` (hasło z komentarza HTML, dowolne i tak odrzucone).
2. **Klucze AWS:** utwórz token *AWS keys*, wygenerowane klucze zapisz w pliku-przynęcie (np. `deploy/aws/credentials`).
   Alert wywołuje np. `aws sts get-caller-identity`. Uwaga: push protection GitHub może blokować wysyłkę kluczy do repo.

## Skrypt testowy (bot)

> Uruchamiać **wyłącznie na własnej aplikacji**. Atak na cudzy system bez zgody właściciela może być przestępstwem.

```bash
# Tryb A – realne klucze Turnstile, bot bez tokenu (CAPTCHA zatrzymuje atak):
pipenv run python -m scripts.bot_attack --target redaktor1 \
    --valid-login czytelnik1 --valid-password "<hasło>"

# Tryb B – testowe klucze "always passes" (symulacja farmy CAPTCHA), token testowy
#          przepuszcza bota, więc widać blokadę konta:
pipenv run python -m scripts.bot_attack --target redaktor1 \
    --valid-login czytelnik1 --valid-password "<hasło>" \
    --captcha-token "XXXX.DUMMY.TOKEN.XXXX"
```

Skrypt sprawdza honeypot, konto-pułapkę, limit prób i zmianę hasła bez tokenu, a na końcu wypisuje
tabelę zestawienia (zabezpieczenie / scenariusz / wynik / status).

---

# Moduł 3 – Monitorowanie i rejestrowanie zdarzeń bezpieczeństwa (wariant 6)

| Element wariantu 6 | Realizacja |
|---|---|
| Format zapisu | Plik tekstowy `logs/audit.log` (`AUDIT_LOG_FILE`), jeden wpis w jednej linii, bez rotacji (rotacja przerwałaby łańcuch). |
| Integralność | Łańcuch MD5: `hash = MD5(treść wpisu łącznie z prev)`, gdzie `prev` to skrót poprzedniego wpisu (dla pierwszego `0`×32). Skrót na końcu linii. Dodatkowo kotwica w bazie (`audit_anchor`: ostatni skrót i liczba wpisów). |
| Reguła z wariantu | **R2:** ≥ 3 próby logowania na zablokowane konto w ciągu 10 min. Liczy się blokada czasowa po limicie prób (`LOGIN_WHILE_LOCKED`) i blokada przez administratora (`LOGIN_BLOCKED_ACCOUNT`). |
| Reguła obowiązkowa | **R1:** ≥ 5 nieudanych logowań na jedno konto w ciągu 5 min (`LOGIN_FAIL`, `LOCKOUT` i oba typy prób na zablokowane konto). |
| Kanał alertu | Powiadomienie w aplikacji: dzwonek 🔔 z licznikiem w menu i strona `/notifications` (Administrator i Audytor). Każdy alert to też wpis `ALERT` w dzienniku. Ta sama reguła nie zgłasza ponownie alertu dla tego samego konta, dopóki poprzedni jest w jej oknie czasowym. |

## Przykładowy wpis

```
2026-12-02T17:59:55.962718Z | user=nieistnieje | ip=127.0.0.1 | action=CAPTCHA_FAIL | result=FAILURE | desc=Niepoprawny token CAPTCHA przy logowaniu [captcha_sent=True] | prev=00000000000000000000000000000000 | hash=f20b061e7e2353ed8eeafca1e21ebd3e
```

Pola: kiedy (UTC), kto (`user`; przy logowaniu – konto, na które logowano), skąd (`ip`), co (`action`, `desc`),
z jakim skutkiem (`result` = `SUCCESS`/`FAILURE`).

## Rejestrowane zdarzenia

| Obszar | Akcje |
|---|---|
| Logowanie | `LOGIN_OK`, `LOGIN_FAIL` (z powodem: nieznany login / złe hasło / OTP wygasło), `LOCKOUT`, `LOGIN_WHILE_LOCKED`, `LOGIN_BLOCKED_ACCOUNT`, `LOGOUT`, `SESSION_EXPIRED`, `SESSION_REVOKED_BLOCKED` |
| Ochrona przed botami (moduł 2) | `CAPTCHA_FAIL`, `BOT_HONEYPOT`, `HONEYTOKEN` (konto-pułapka), `CANARY_ERROR` |
| Hasła | `PASSWORD_CHANGE`, `PASSWORD_CHANGE_FAIL`, `PASSWORD_CHANGE_CAPTCHA_FAIL`, `PASSWORD_RESET` |
| Administracja | `USER_CREATE`, `USER_UPDATE`, `ROLE_CHANGE`, `USER_BLOCK`, `USER_UNBLOCK`, `USER_DELETE`, `SYSTEM_ACCOUNT_PROTECTED`, `SETTINGS_CHANGE` (lista zmian `pole: stara→nowa`) |
| Dostęp | `ACCESS_DENIED` (ścieżka i wymagane uprawnienie), `CSRF_FAIL` |
| Dziennik | `AUDIT_VIEW`, `AUDIT_EXPORT`, `AUDIT_VERIFY`, `ALERT`, `NOTIFICATION_READ` |

## Ochrona danych i dziennika

- **Log injection:** `audit.clean()` zamienia `\` → `\\`, CR/LF/TAB → `\r` `\n` `\t`, inne znaki sterujące → `\xNN`,
  `|` → `\|`, i przycina pole do 500 znaków. Wpis zawsze zajmuje jedną linię i nie da się podrobić pól.
- **Brak sekretów:** hasła (także błędne), tokeny sesji, CSRF i hasła jednorazowe nie są zapisywane.
  `log_event` odrzuca pola o nazwach zawierających `password`, `token`, `otp`, `secret`, `csrf`, `cookie` lub `key`.
- **Eksport CSV:** komórki zaczynające się od `= + - @` są poprzedzane apostrofem (ochrona przed CSV injection).
- **Brak edycji i wyłączania:** w aplikacji nie ma endpointów edycji ani usuwania wpisów ani ustawienia wyłączającego
  logowanie. Jeśli wpisu nie da się zapisać, żądanie kończy się błędem (fail closed).
- **Zapis:** blokada wiersza `audit_anchor` (`SELECT … FOR UPDATE`) serializuje zapisy także między procesami.

## Przeglądarka logów – `/admin/audit`

- Filtry: użytkownik, data od/do, typ zdarzenia, wynik. Paginacja po 100 wpisów, najnowsze na górze.
- Eksport z bieżącymi filtrami: **CSV** (do Excela) i **TXT** (surowe linie z `prev`/`hash` – łańcuch można sprawdzić poza aplikacją).
- **Weryfikuj integralność** (tylko Administrator). Typy problemów:
  - `MODIFIED`: zmieniona treść wpisu (numer linii).
  - `BROKEN_LINK`: usunięty, wstawiony lub przestawiony wpis przed wskazaną linią.
  - `TRUNCATED`: ucięty koniec pliku (wykrywa kotwica).
  - `ANCHOR_MISMATCH`: np. przeliczony na nowo cały łańcuch.
  - `UNPARSEABLE`: uszkodzona linia.
- Audytor: tylko odczyt i eksport. Próba weryfikacji lub wejścia w ustawienia → 403 i wpis `ACCESS_DENIED`.

## Demonstracja wykrycia manipulacji

1. Zaloguj się jako ADMIN → *Dziennik zdarzeń* → **Weryfikuj integralność** → „Dziennik nienaruszony”.
2. Otwórz `logs/audit.log` w edytorze i zmień np. `user=jan` na `user=ktos` w jednej linii → weryfikacja: `MODIFIED`, linia N.
3. Usuń jedną linię ze środka → `BROKEN_LINK` w linii następnej. Usuń ostatnią linię → `TRUNCATED`.

Uwaga: zapisz plik w kodowaniu UTF-8 bez BOM. Końce linii CRLF są tolerowane.

## Uwagi do sprawozdania – MD5 i ograniczenia mechanizmu

- MD5 (i SHA-1) uznaje się za przestarzałe:
  - Kolizje MD5 da się wygenerować w sekundy (Wang 2004, atak chosen-prefix), a SHA-1 złamano praktycznie (SHAttered 2017).
  - Oba są bardzo szybkie, więc łatwo je liczyć masowo.
  - Dziś zaleca się SHA-256/SHA-3, a do uwierzytelniania wpisów – HMAC z tajnym kluczem.
- Łańcuch bez klucza nie chroni przed atakującym z dostępem do pliku: może zmienić wpis i przeliczyć wszystkie
  kolejne skróty. Tu wykrywa to kotwica w bazie, ale atakujący z dostępem także do bazy obejdzie i ją. Realna ochrona:
  - HMAC z kluczem poza serwerem
  - wysyłka logów na bieżąco do zewnętrznego SIEM (Wazuh, Loki)
  - nośniki WORM
  - okresowe publikowanie skrótu (anchoring)

## Testy modułu 3

`tests/test_module3.py` (23 testy): łańcuch i wykrywanie zmian/usunięć/ucięcia, przeliczony łańcuch, log injection,
brak haseł/tokenów/OTP w logu, rejestrowanie akcji administratora i odmów dostępu, reguły R1/R2 (obie blokady,
brak duplikatów), powiadomienia, filtry, eksport CSV/TXT, CSV injection, uprawnienia Audytora.
