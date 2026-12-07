#!/usr/bin/env python3
"""
TLS- & Zertifikatskette-Web-Check (abgespecktes SSL-Labs) – Web + API.

Nur Python-Standardbibliothek. Start:
    python3 tlscheck_web.py                # Port 8765, 0.0.0.0
    python3 tlscheck_web.py --port 9000 --bind 127.0.0.1

Umgebungsvariablen:
    TLS_CHECK_PASSWORD        Login erforderlich (Klartext oder hash:ITER$salt$dk,
                              Hash erzeugen mit: python3 tlscheck_web.py --make-hash)
    TLS_CHECK_TRUST_PROXY=1   Client-IP/Schema aus X-Real-IP/X-Forwarded-Proto
                              (nur hinter einem Reverse Proxy setzen)
    TLS_CHECK_BLOCK_PRIVATE   interne Ziele sperren (Default 1, 0 = erlauben)
    TLS_CHECK_LANG            Fallback-Sprache für die API (de/en, Default de)
    TLS_CHECK_PUBLIC=1        Prüfen ohne Login erlauben (mit Cache + Limits);
                              Angemeldete bleiben ohne Limits
    TLS_CHECK_PUBLIC_COUNTRIES  Länder, aus denen ohne Login geprüft werden darf
                              (Default CH,LI; leer = alle), Liste: geo.csv
    TLS_CHECK_AUDIT_DIR       Audit-Protokoll (JSON-Zeilen, eine Datei pro Tag)
                              in diesem Verzeichnis; Ansicht unter /audit
    TLS_CHECK_AUDIT_DAYS      Aufbewahrung in Tagen (Default 30)

Die eigentliche Prüfung läuft serverseitig als Subprozess:
    python3 tlscheck.py <host> --json --lang <de|en>
Damit bleibt jede Anfrage isoliert (keine Global-State-Probleme bei
mehreren parallelen Checks) und der Truststore-Build pro Check ist klein.
"""

import argparse
import base64
import bisect
import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

HERE = Path(__file__).resolve().parent
CHECKER = HERE / "tlscheck.py"
STATIC = HERE / "static"
PY = sys.executable or "python3"

# Max. parallele Checks (Subprocess-Budget) – davor: 503.
MAX_CONCURRENT_CHECKS = 5
_check_slots = threading.Semaphore(MAX_CONCURRENT_CHECKS)

BLOCK_PRIVATE = os.environ.get("TLS_CHECK_BLOCK_PRIVATE", "1").lower() \
    not in ("0", "false", "no", "off")
DEFAULT_LANG = os.environ.get("TLS_CHECK_LANG", "de").lower()
if DEFAULT_LANG not in ("de", "en"):
    DEFAULT_LANG = "de"

# --- Passwort-Auth (optional, via ENV) -------------------------------------
# TLS_CHECK_PASSWORD gesetzt → Login erforderlich: Formular unter /login
# (Browser) bzw. HTTP Basic für /api/* (Skripte, curl -u). Sessions liegen
# serverseitig im Speicher: Logout widerruft sofort; nach einem Neustart
# ist eine neue Anmeldung nötig.
AUTH_ENABLED = bool(os.environ.get("TLS_CHECK_PASSWORD"))
SESSION_COOKIE = "tlscheck_session"
_SESSION_TTL = 12 * 3600          # 12 h gültig (absolut)
_SESSION_MAX = 1000
_sessions = {}                    # token -> ablauf
_session_lock = threading.Lock()

_LOGIN_MAX_ATTEMPTS = 10         # pro Client-IP, dann 5 min Sperre
_LOGIN_LOCK_SECONDS = 300
_LOGIN_MAX_TRACKED = 10_000      # Speicher-Deckel für die IP-Tabelle
_login_state = {}                # ip -> [fehlversuche, gesperrt_bis]
_login_lock = threading.Lock()
# TLS_CHECK_TRUST_PROXY=1 → Client-IP aus X-Real-IP (nur hinter einem Reverse
#   Proxy setzen, der den Header selbst überschreibt – sonst fälschbar).
TRUST_PROXY = os.environ.get("TLS_CHECK_TRUST_PROXY", "") in ("1", "true")

PBKDF2_ITER = 600_000            # OWASP-Empfehlung (PBKDF2-HMAC-SHA256)


def _password_hash(password):
    """PBKDF2-HMAC-SHA256 (iter, salt hex, hash hex)."""
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt,
                             PBKDF2_ITER)
    return f"{PBKDF2_ITER}${salt.hex()}${dk.hex()}"


def _password_ok(password):
    """Prüft Passwort gegen ENV-TLS_CHECK_PASSWORD (plain oder hash-Format)."""
    ref = os.environ["TLS_CHECK_PASSWORD"]
    if ref.startswith(("plain:", "hash:")):
        kind, ref = ref.split(":", 1)
    else:
        kind = "plain"
    pw = password.encode("utf-8")
    if kind == "plain":
        return hmac.compare_digest(ref.encode("utf-8"), pw)
    try:
        iters_s, salt_s, dk_s = ref.split("$", 2)
        iters, salt, dk = int(iters_s), bytes.fromhex(salt_s), bytes.fromhex(dk_s)
    except (ValueError, TypeError):
        return False
    calc = hashlib.pbkdf2_hmac("sha256", pw, salt, iters)
    return hmac.compare_digest(calc, dk)


def _session_new():
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _session_lock:
        for k in [k for k, exp in _sessions.items() if exp <= now]:
            del _sessions[k]
        while len(_sessions) >= _SESSION_MAX:
            del _sessions[next(iter(_sessions))]
        _sessions[token] = now + _SESSION_TTL
    return token


def _session_valid(token):
    if not token:
        return False
    with _session_lock:
        exp = _sessions.get(token)
        if exp is None:
            return False
        if exp <= time.time():
            del _sessions[token]
            return False
        return True


def _session_drop(token):
    with _session_lock:
        _sessions.pop(token, None)


def _login_prune(now):
    """Abgelaufene Sperren entfernen; bei Überlauf älteste Einträge verwerfen."""
    for ip in [ip for ip, (_, until) in _login_state.items()
               if until and until <= now]:
        del _login_state[ip]
    while len(_login_state) >= _LOGIN_MAX_TRACKED:
        del _login_state[next(iter(_login_state))]


def _login_allowed(ip):
    """Rate-Limit pro IP: nach N Fehlversuchen 5 min Sperre."""
    with _login_lock:
        st = _login_state.get(ip)
        return not (st and st[1] and time.time() < st[1])


def _login_note_success(ip):
    with _login_lock:
        _login_state.pop(ip, None)


def _login_note_failure(ip):
    with _login_lock:
        now = time.time()
        st = _login_state.get(ip)
        if st is None:
            _login_prune(now)
            st = _login_state[ip] = [0, 0.0]
        elif st[1] and st[1] <= now:     # Sperre abgelaufen → neu zählen
            st[:] = [0, 0.0]
        st[0] += 1
        if st[0] >= _LOGIN_MAX_ATTEMPTS:
            st[1] = now + _LOGIN_LOCK_SECONDS


# --- Öffentlicher Modus: Cache + Limits (nur für nicht angemeldete Clients) ---
# Hauptrisiko ist nicht die Last, sondern Missbrauch als Scanner gegen fremde
# Hosts. Deshalb: Ergebnis-Cache, Limit pro Client-IP, Limit pro Ziel und
# eine Bremse gegen Port-Scans (verschiedene Ports pro Host und IP).
PUBLIC = os.environ.get("TLS_CHECK_PUBLIC", "") in ("1", "true")
CACHE_TTL = 600                  # Ergebnis 10 min wiederverwenden
CACHE_REFRESH_AFTER = 120        # "Neu prüfen" frühestens nach 2 min
IP_LIMIT = (10, 600)             # max. 10 echte Checks pro IP in 10 min
TARGET_LIMIT = (6, 3600)         # max. 6 echte Checks pro Ziel-Host in 1 h
PORTS_LIMIT = (4, 86400)         # max. 4 verschiedene Ports pro Host+IP in 24 h
_MAX_TRACKED = 20_000            # Speicher-Deckel je Tabelle

_cache = {}                      # (host, port, opts, lang) -> (zeit, data, code)
_ip_hits = {}                    # ip -> [zeitpunkte]
_target_hits = {}                # host -> [zeitpunkte]
_ip_ports = {}                   # (ip, host) -> {port: zeitpunkt}
_public_lock = threading.Lock()


# Länderbeschränkung für den öffentlichen Modus: Bereiche aus geo.csv (beim
# Image-Build aus der DB-IP-Liste erzeugt), Suche per bisect.
PUBLIC_COUNTRIES = {c.strip().upper() for c in
                    os.environ.get("TLS_CHECK_PUBLIC_COUNTRIES", "CH,LI").split(",")
                    if c.strip()}
GEO_FILE = HERE / "geo.csv"
_geo = {4: ([], [], []), 6: ([], [], [])}   # version -> (starts, ends, länder)
GEO_SOURCE = ""


def load_geo():
    global GEO_SOURCE
    if not GEO_FILE.exists():
        return 0
    rows = []
    with open(GEO_FILE, encoding="utf-8") as f:
        for line in f:
            if line.startswith("#"):
                GEO_SOURCE = line[1:].strip()
                continue
            v, a, b, cc = line.strip().split(",")
            rows.append((int(v), int(a), int(b), cc))
    rows.sort()
    for v, a, b, cc in rows:
        starts, ends, ccs = _geo[v]
        starts.append(a)
        ends.append(b)
        ccs.append(cc)
    return len(rows)


def geo_country(ip):
    """Ländercode zur IP, 'LAN' für private Adressen, None wenn unbekannt."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.is_private or addr.is_loopback:
        return "LAN"
    starts, ends, ccs = _geo[addr.version]
    i = bisect.bisect_right(starts, int(addr)) - 1
    return ccs[i] if i >= 0 and int(addr) <= ends[i] else None


def _split_target(hostport):
    """'host', 'host:8443', '[::1]:443', '::1' -> (host klein, port)."""
    h = hostport
    if h.startswith("["):
        name, _, rest = h[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    elif h.count(":") == 1:
        name, _, port = h.partition(":")
    else:
        name, port = h, ""
    try:
        port = int(port) if port else 443
    except ValueError:
        port = 443
    return name.lower().rstrip("."), port


def _trim(table, key, window, now):
    """Zeitstempel-Liste auf das Fenster kürzen (legt Eintrag an)."""
    hits = [t for t in table.get(key, ()) if t > now - window]
    if key not in table and len(table) >= _MAX_TRACKED:
        del table[next(iter(table))]
    table[key] = hits
    return hits


def _cache_get(key, now):
    with _public_lock:
        hit = _cache.get(key)
        if hit and hit[0] > now - CACHE_TTL:
            return hit
        _cache.pop(key, None)
        return None


def _cache_put(key, data, code):
    with _public_lock:
        now = time.time()
        for k in [k for k, v in _cache.items() if v[0] <= now - CACHE_TTL]:
            del _cache[k]
        while len(_cache) >= _MAX_TRACKED:
            del _cache[next(iter(_cache))]
        _cache[key] = (now, data, code)


def _public_admit(ip, host, port, now):
    """Prüft die Limits und bucht den Check -> None oder (fehler-key, retry-s)."""
    with _public_lock:
        ip_hits = _trim(_ip_hits, ip, IP_LIMIT[1], now)
        if len(ip_hits) >= IP_LIMIT[0]:
            return "rl_ip", int(ip_hits[0] + IP_LIMIT[1] - now) + 1
        t_hits = _trim(_target_hits, host, TARGET_LIMIT[1], now)
        if len(t_hits) >= TARGET_LIMIT[0]:
            return "rl_target", int(t_hits[0] + TARGET_LIMIT[1] - now) + 1
        key = (ip, host)
        ports = {p: t for p, t in _ip_ports.get(key, {}).items()
                 if t > now - PORTS_LIMIT[1]}
        if port not in ports and len(ports) >= PORTS_LIMIT[0]:
            _ip_ports[key] = ports
            return "rl_ports", int(min(ports.values()) + PORTS_LIMIT[1] - now) + 1
        if key not in _ip_ports and len(_ip_ports) >= _MAX_TRACKED:
            del _ip_ports[next(iter(_ip_ports))]
        ports[port] = now
        _ip_ports[key] = ports
        ip_hits.append(now)
        t_hits.append(now)
        return None


# --- Audit-Protokoll ----------------------------------------------------------
# Eine JSON-Zeile pro Ereignis (Check, Login, Logout) in audit-YYYY-MM-DD.jsonl.
# Ältere Dateien als TLS_CHECK_AUDIT_DAYS werden einmal pro Tag gelöscht.
AUDIT_DIR = Path(os.environ["TLS_CHECK_AUDIT_DIR"]) \
    if os.environ.get("TLS_CHECK_AUDIT_DIR") else None
try:
    AUDIT_DAYS = max(1, int(os.environ.get("TLS_CHECK_AUDIT_DAYS", "30")))
except ValueError:
    AUDIT_DAYS = 30
AUDIT_MAX_ROWS = 5000            # Obergrenze pro Abfrage in der Ansicht
_audit_lock = threading.Lock()
_audit_pruned = ""               # Datum des letzten Aufräumens


def _audit_files(days):
    """Audit-Dateien der letzten <days> Tage, neueste zuerst."""
    today = datetime.datetime.now(datetime.timezone.utc).date()
    for i in range(days):
        f = AUDIT_DIR / f"audit-{today - datetime.timedelta(days=i)}.jsonl"
        if f.exists():
            yield f


def audit(event, **fields):
    global _audit_pruned
    if AUDIT_DIR is None:
        return
    now = datetime.datetime.now(datetime.timezone.utc)
    row = {"ts": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "event": event, **fields}
    day = now.strftime("%Y-%m-%d")
    try:
        with _audit_lock:
            with open(AUDIT_DIR / f"audit-{day}.jsonl", "a", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
            if _audit_pruned != day:
                _audit_pruned = day
                cutoff = f"audit-{(now - datetime.timedelta(days=AUDIT_DAYS)).date()}.jsonl"
                for old in AUDIT_DIR.glob("audit-*.jsonl"):
                    if old.name < cutoff:
                        old.unlink()
    except OSError as e:
        sys.stderr.write(f"Audit nicht schreibbar: {e}\n")


def audit_read(days):
    rows = []
    with _audit_lock:
        for f in _audit_files(days):
            lines = f.read_text("utf-8").splitlines()
            for line in reversed(lines):
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
                if len(rows) >= AUDIT_MAX_ROWS:
                    return rows
    return rows


def _wait_text(seconds):
    """Wartezeit für Meldungen: '7 min' bzw. ab 90 min '3 h'."""
    minutes = max(1, -(-seconds // 60))
    return f"{-(-minutes // 60)} h" if minutes >= 90 else f"{minutes} min"


def _cookie_named(name, raw):
    """Sucht einen Cookie-Wert im raw-Cookie-Header (None falls nicht da)."""
    for part in (raw or "").split(";"):
        part = part.strip()
        if part.startswith(name + "="):
            return part[len(name) + 1:]
    return None

# Host muss wie ein Hostname / IP (optional mit :Port) aussehen.
HOST_RE = re.compile(
    r"^(?:"
    r"[\d.]{7,15}"                                  # IPv4
    r"|\[?[0-9A-Fa-f:]{2,39}\]?"                    # IPv6 (kurz, optional [..])
    r"|[A-Za-z0-9]([A-Za-z0-9.\-]{0,253})?"         # Hostname
    r")?(?::\d{1,5})?$"
)


def run_check(hostport, lang, timeout=None, ocsp=False, no_aia=False, fast=False):
    """tlscheck.py als Subprozess ausführen -> (json-obj|dict, exitcode).
    timeout = Timeout pro Verbindung (None = Default des Checkers, 6 s);
    die Gesamtdauer begrenzt subprocess.run (180 s)."""
    cmd = [PY, str(CHECKER), hostport, "--json", "--lang", lang]
    if timeout:
        cmd += ["--timeout", str(timeout)]
    if ocsp:
        cmd += ["--ocsp"]
    if no_aia:
        cmd += ["--no-aia"]
    if fast:
        cmd += ["--fast"]
    cmd += ["--block-private" if BLOCK_PRIVATE else "--allow-private"]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        return {"host": hostport, "error": _msg(lang, "timeout")}, 2
    out = (p.stdout or "").strip() or (p.stderr or "").strip()
    try:
        return json.loads(out), p.returncode
    except json.JSONDecodeError:
        return {"host": hostport, "error": out or _msg(lang, "noout")}, 2


MESSAGES = {
    "timeout": ("Prüfung dauerte zu lange (Timeout).", "Check took too long (timeout)."),
    "noout": ("keine Ausgabe", "no output"),
    "nohost": ("Kein Host angegeben.", "No host given."),
    "badhost": ("'{h}' sieht nicht wie Hostname/IP(:Port) aus.",
                "'{h}' does not look like a hostname/IP(:port)."),
    "busy": ("Alle Prüf-Slots belegt – bitte in wenigen Sekunden erneut versuchen.",
             "All check slots busy – please retry in a few seconds."),
    "login": ("Login erforderlich.", "Login required."),
    "notfound": ("nicht gefunden", "not found"),
    "geo": ("Prüfungen ohne Anmeldung sind nur aus der Schweiz und Liechtenstein möglich.",
            "Checks without signing in are only available from Switzerland and Liechtenstein."),
    "rl_ip": ("Zu viele Prüfungen von deiner Adresse – bitte in {m} erneut versuchen.",
              "Too many checks from your address – please try again in {m}."),
    "rl_target": ("Dieses Ziel wurde zuletzt sehr oft geprüft – bitte in {m} erneut versuchen.",
                  "This target has been checked very often – please try again in {m}."),
    "rl_ports": ("Zu viele verschiedene Ports für diesen Host – bitte in {m} erneut "
                 "versuchen oder anmelden.",
                 "Too many different ports for this host – please try again in {m} "
                 "or sign in."),
}


def _msg(lang, key, **kw):
    de, en = MESSAGES[key]
    return (en if lang == "en" else de).format(**kw)

# --- Statische Dateien (beim Start geladen, ohne Verzeichnis-Zugriff) --------

ASSET_TYPES = {".css": "text/css; charset=utf-8",
               ".js": "text/javascript; charset=utf-8",
               ".svg": "image/svg+xml",
               ".woff2": "font/woff2"}
ASSETS = {}
PAGES = {}

LEGAL_HTML = (
    '<nav class="foot legal-links"><a href="/impressum" data-i18n="legal.imprint"></a>'
    '<span aria-hidden="true">·</span>'
    '<a href="/datenschutz" data-i18n="legal.privacy"></a>'
    '<span aria-hidden="true">·</span>'
    '<a href="https://db-ip.com" rel="noopener" data-i18n="legal.geo"></a></nav>')

LOGIN_HTML = (
    '<a href="/login" class="iconbtn" data-i18n-title="login.title">'
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
    'stroke-linecap="round" stroke-linejoin="round"><path d="M15 4h3a2 2 0 0 1 2 2v12'
    'a2 2 0 0 1-2 2h-3M10 17l5-5-5-5M15 12H3"/></svg>'
    '<span class="lbl" data-i18n="login.title"></span></a>')

AUDIT_LINK_HTML = (
    '<a href="/audit" class="iconbtn" data-i18n-title="audit.title">'
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
    'stroke-linecap="round" stroke-linejoin="round"><path d="M8 4h8l4 4v12a1 1 0 0 1-1 1H5'
    'a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1z"/><path d="M8 12h8M8 16h5"/></svg>'
    '<span class="lbl" data-i18n="audit.short"></span></a>')

LOGOUT_HTML = (
    '<form method="post" action="/logout" class="logout">'
    '<button type="submit" class="iconbtn" data-i18n-title="logout">'
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
    'stroke-linecap="round" stroke-linejoin="round"><path d="M15 4h3a2 2 0 0 1 2 2v12'
    'a2 2 0 0 1-2 2h-3M10 17l5-5-5-5M15 12H3"/></svg>'
    '<span class="lbl" data-i18n="logout"></span></button></form>')


def load_static():
    for p in STATIC.iterdir():
        if p.suffix in ASSET_TYPES and not p.name.startswith("_"):
            ASSETS[p.name] = (p.read_bytes(), ASSET_TYPES[p.suffix])
    header = (STATIC / "_header.html").read_text("utf-8")
    # index = angemeldet (Logout-Knopf), public = offen ohne Login (Login-Knopf)
    for page, src, button, public in (
            ("index", "index", AUDIT_LINK_HTML * bool(AUDIT_DIR and AUTH_ENABLED)
             + (LOGOUT_HTML if AUTH_ENABLED else ""), False),
            ("public", "index", LOGIN_HTML if AUTH_ENABLED else "", True),
            ("audit", "audit", LOGOUT_HTML, False),
            ("login", "login", "", False),
            ("impressum", "impressum", "", False),
            ("datenschutz", "datenschutz", "", False)):
        html = (STATIC / f"{src}.html").read_text("utf-8")
        PAGES[page] = (html.replace("{{HEADER}}", header.replace("{{LOGOUT}}", button))
                       .replace("{{BLOCK}}", "1" if BLOCK_PRIVATE else "0")
                       .replace("{{PUBLIC}}", "1" if public else "0")
                       .replace("{{LEGAL}}", LEGAL_HTML)
                       .encode("utf-8"))


CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; "
       "style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; "
       "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")


class Handler(BaseHTTPRequestHandler):
    server_version = "TLSWebCheck/2.0"
    sys_version = ""

    # ---------------------------------------------------------- Antworten
    def _send(self, code, body, ctype="application/json; charset=utf-8",
              extra_headers=None, cache="no-store"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        if ctype.startswith("text/html"):
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("Referrer-Policy", "same-origin")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _json(self, code, obj, extra_headers=None):
        self._send(code, json.dumps(obj, ensure_ascii=False),
                   extra_headers=extra_headers)

    def _redirect(self, location, cookie=None):
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    # ---------------------------------------------------------- Client-Infos
    def _client_ip(self):
        if TRUST_PROXY:
            real = self.headers.get("X-Real-IP", "").strip()
            if real:
                return real
        return self.client_address[0]

    def _is_https(self):
        return TRUST_PROXY and \
            self.headers.get("X-Forwarded-Proto", "").lower() == "https"

    def _cookie(self, value, max_age):
        # Secure nur, wenn der Browser wirklich per HTTPS kommt – sonst würde
        # er das Cookie bei reinem HTTP im LAN gar nicht speichern.
        return (f"{SESSION_COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; "
                f"Max-Age={max_age}" + ("; Secure" if self._is_https() else ""))

    def _same_origin(self):
        """CSRF-Schutz für POST: Origin (bzw. Referer) muss zum Host passen."""
        host = self.headers.get("Host", "")
        src = self.headers.get("Origin") or self.headers.get("Referer") or ""
        if not src or src == "null":
            return False
        return urlparse(src).netloc == host

    def _lang(self, q=None):
        lang = ((q or {}).get("lang", [""])[0] or "").lower()
        if lang in ("de", "en"):
            return lang
        al = self.headers.get("Accept-Language", "").lower()
        if al.startswith("en"):
            return "en"
        if al.startswith("de"):
            return "de"
        return DEFAULT_LANG

    # ---------------------------------------------------------- Auth
    def _session_token(self):
        return _cookie_named(SESSION_COOKIE, self.headers.get("Cookie", ""))

    def _authorized(self, allow_basic=False):
        """Session-Cookie (Browser) oder HTTP Basic (nur API, z. B. curl -u)."""
        if not AUTH_ENABLED:
            return True
        if _session_valid(self._session_token()):
            return True
        auth = self.headers.get("Authorization", "")
        if allow_basic and auth.lower().startswith("basic "):
            try:
                _, _, pw = base64.b64decode(auth[6:]).decode("utf-8").partition(":")
            except Exception:
                pw = ""
            return self._check_password(pw) == "ok"
        return False

    def _check_password(self, pw):
        ip = self._client_ip()
        if not _login_allowed(ip):
            return "locked"
        if pw and _password_ok(pw):
            _login_note_success(ip)
            return "ok"
        _login_note_failure(ip)
        return "bad"

    # ---------------------------------------------------------- Routen
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        u = urlparse(self.path)
        path = u.path
        if path == "/healthz":
            self._json(200, {"ok": True})
            return
        if path.startswith("/assets/"):
            a = ASSETS.get(path[len("/assets/"):])
            if a is None:
                self._json(404, {"error": "not found"})
            else:
                self._send(200, a[0], a[1], cache="no-cache")
            return
        if path in ("/impressum", "/datenschutz"):
            self._send(200, PAGES[path[1:]], "text/html; charset=utf-8")
            return
        if path == "/login":
            if not AUTH_ENABLED or self._authorized():
                self._redirect("/")
            else:
                self._send(200, PAGES["login"], "text/html; charset=utf-8")
            return
        if path in ("/", "/index.html"):
            if self._authorized():
                self._send(200, PAGES["index"], "text/html; charset=utf-8")
            elif PUBLIC:
                self._send(200, PAGES["public"], "text/html; charset=utf-8")
            else:
                self._redirect("/login")
            return
        if path == "/api/check":
            self._api_check(parse_qs(u.query))
            return
        if path in ("/audit", "/api/audit"):
            # nur mit Login: ohne Passwort wäre das Protokoll öffentlich
            if AUDIT_DIR is None or not AUTH_ENABLED:
                self._json(404, {"error": _msg(self._lang(), "notfound")})
            elif not self._authorized(allow_basic=(path == "/api/audit")):
                if path == "/audit":
                    self._redirect("/login?next=audit")
                else:
                    self._json(401, {"error": _msg(self._lang(), "login")})
            elif path == "/audit":
                self._send(200, PAGES["audit"], "text/html; charset=utf-8")
            else:
                self._api_audit(parse_qs(u.query))
            return
        self._json(404, {"error": _msg(self._lang(), "notfound")})

    def do_POST(self):
        path = urlparse(self.path).path
        if path not in ("/login", "/logout"):
            self._json(404, {"error": "not found"})
            return
        if not self._same_origin():
            self._redirect("/login?e=origin")
            return
        if path == "/logout":
            if _session_valid(self._session_token()):
                audit("logout", ip=self._client_ip())
            _session_drop(self._session_token())
            self._redirect("/login?e=out", cookie=self._cookie("", 0))
            return
        if not AUTH_ENABLED:
            self._redirect("/")
            return
        try:
            n = min(int(self.headers.get("Content-Length") or 0), 4096)
        except ValueError:
            n = 0
        form = parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        result = self._check_password(form.get("password", [""])[0])
        audit("login", ip=self._client_ip(), cc=geo_country(self._client_ip()),
              result=result)
        # nur feste Ziele zulassen (kein offener Redirect)
        nxt = "audit" if form.get("next", [""])[0] == "audit" else ""
        if result == "ok":
            self._redirect("/" + nxt, cookie=self._cookie(_session_new(), _SESSION_TTL))
        else:
            self._redirect(f"/login?e={result}" + (f"&next={nxt}" if nxt else ""))

    def _api_check(self, q):
        lang = self._lang(q)
        authorized = self._authorized(allow_basic=True)
        if not authorized and not PUBLIC:
            # Bewusst ohne WWW-Authenticate: kein Browser-Popup mehr.
            self._json(401, {"error": _msg(lang, "login")})
            return
        host = (q.get("host", [""])[0]).strip()
        ocsp = q.get("ocsp", ["0"])[0] in ("1", "true")
        no_aia = q.get("no_aia", ["0"])[0] in ("1", "true")
        fast = q.get("fast", ["0"])[0] in ("1", "true")
        if not host:
            self._json(400, {"error": _msg(lang, "nohost")})
            return
        # leicht sanitized: Whitespace raus, Länge begrenzt
        host = re.sub(r"\s+", "", host)[:256]
        if not HOST_RE.match(host):
            self._json(400, {"error": _msg(lang, "badhost", h=host)})
            return
        name, port = _split_target(host)
        key = (name, port, ocsp, no_aia, fast, lang)
        now = time.time()
        opts = ",".join(o for o, on in (("ocsp", ocsp), ("no_aia", no_aia),
                                         ("fast", fast)) if on)
        ip = self._client_ip()
        cc = geo_country(ip)
        log = dict(ip=ip, cc=cc, user="login" if authorized else "public",
                   host=name, port=port, opts=opts)
        if not authorized and PUBLIC_COUNTRIES and cc != "LAN" \
                and cc not in PUBLIC_COUNTRIES:
            audit("check", **log, result="geo")
            self._json(403, {"error": _msg(lang, "geo"), "geo_blocked": True})
            return
        if not authorized:
            # Öffentlich: Ergebnis aus dem Cache, solange es frisch genug ist
            refresh = q.get("refresh", ["0"])[0] in ("1", "true")
            hit = _cache_get(key, now)
            if hit and not (refresh and now - hit[0] >= CACHE_REFRESH_AFTER):
                audit("check", **log, result="cached",
                      grade=(hit[1].get("summary") or {}).get("grade"))
                self._reply(hit[1], hit[2], age=now - hit[0])
                return
            denied = _public_admit(self._client_ip(), name, port, now)
            if denied:
                err, retry = denied
                audit("check", **log, result=err)
                self._json(429, {"error": _msg(lang, err, m=_wait_text(retry)),
                                 "rate_limited": True},
                           extra_headers={"Retry-After": str(retry)})
                return
        # DoS-Schutz: max. MAX_CONCURRENT_CHECKS parallele Checks
        if not _check_slots.acquire(blocking=False):
            audit("check", **log, result="busy")
            self._json(503, {"error": _msg(lang, "busy")},
                       extra_headers={"Retry-After": "5"})
            return
        t0 = time.time()
        try:
            data, code = run_check(host, lang, ocsp=ocsp, no_aia=no_aia,
                                   fast=fast)
        finally:
            _check_slots.release()
        audit("check", **log,
              result="ok" if code in (0, 1) else
              "blocked" if data.get("blocked") else "error",
              grade=(data.get("summary") or {}).get("grade"),
              dur=round(time.time() - t0, 1))
        if code in (0, 1):
            _cache_put(key, data, code)
        self._reply(data, code)

    def _api_audit(self, q):
        try:
            days = min(max(int(q.get("days", ["7"])[0]), 1), AUDIT_DAYS)
        except ValueError:
            days = 7
        rows = audit_read(days)
        if q.get("format", [""])[0] == "csv":
            cols = ["ts", "event", "user", "ip", "cc", "host", "port", "opts",
                    "result", "grade", "dur"]
            def cell(v):
                v = "" if v is None else str(v)
                if v[:1] in ("=", "+", "-", "@"):      # keine Formeln in Excel
                    v = "'" + v
                return '"' + v.replace('"', '""') + '"'
            csv = "\r\n".join([",".join(cols)] +
                               [",".join(cell(r.get(c)) for c in cols) for r in rows])
            self._send(200, "\ufeff" + csv + "\r\n", "text/csv; charset=utf-8",
                       extra_headers={"Content-Disposition":
                                      f'attachment; filename="sslcheck-audit-{days}d.csv"'})
            return
        self._json(200, {"days": days, "retention_days": AUDIT_DAYS,
                         "truncated": len(rows) >= AUDIT_MAX_ROWS, "rows": rows})

    def _reply(self, data, code, age=None):
        if age is not None:
            data = dict(data, cached={"age": int(age),
                                      "refresh_after": max(0, int(CACHE_REFRESH_AFTER - age))})
        self._json(200 if code in (0, 1) else
                   (403 if data.get("blocked") else 502), data)

    def log_message(self, fmt, *args):
        sys.stderr.write("[%s] %s %s\n" %
                         (self.log_date_time_string(), self._client_ip(),
                          fmt % args))


def main():
    ap = argparse.ArgumentParser(description="TLS-Web-Check")
    ap.add_argument("--bind", default="0.0.0.0", help="Bind-Adresse (Default 0.0.0.0)")
    ap.add_argument("--port", type=int, default=8765, help="Port (Default 8765)")
    ap.add_argument("--make-hash", action="store_true",
                    help="Passwort (interaktiv) zu hash:ITER$salt$dk hashen und beenden")
    args = ap.parse_args()
    if args.make_hash:
        import getpass
        pw = getpass.getpass("Passwort / password (TLS_CHECK_PASSWORD): ")
        print("hash:" + _password_hash(pw))
        print("(Als TLS_CHECK_PASSWORD setzen / set as TLS_CHECK_PASSWORD)")
        return
    load_static()
    geo_rows = load_geo()
    if PUBLIC and PUBLIC_COUNTRIES and not geo_rows:
        sys.exit(f"{GEO_FILE} fehlt – ohne Länderliste kein öffentlicher Modus "
                 "(TLS_CHECK_PUBLIC_COUNTRIES= leer setzen, um ihn ohne zu erlauben)")
    httpd = ThreadingHTTPServer((args.bind, args.port), Handler)
    print(f"TLS-Web-Check: http://{args.bind}:{args.port} (Checker: {CHECKER})")
    print(f"  Login: {'an/on' if AUTH_ENABLED else 'aus/off'} · "
          f"interne Ziele / internal targets: "
          f"{'gesperrt/blocked' if BLOCK_PRIVATE else 'erlaubt/allowed'} · "
          f"Proxy-Header: {'vertraut/trusted' if TRUST_PROXY else 'ignoriert/ignored'} · "
          f"öffentlich/public: {'ja/yes' if PUBLIC else 'nein/no'} · "
          f"Audit: {AUDIT_DIR or 'aus/off'}")
    if PUBLIC:
        print(f"  Länder ohne Login / countries without login: "
              f"{','.join(sorted(PUBLIC_COUNTRIES)) or 'alle/all'} · "
              f"{geo_rows} Bereiche / ranges · {GEO_SOURCE}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nBeendet / stopped.")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
