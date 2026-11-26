#!/usr/bin/env python3
"""
CyberGuard Practice Range — a DELIBERATELY VULNERABLE web app ("Harbor Supply").

Run it natively (no VM, no Docker, standard library only):

    python3 src/range/target.py            # http://127.0.0.1:8899

Safety design — the vulnerabilities are real, the blast radius is not:
  • Binds to 127.0.0.1 only and rejects any other Host header (blocks DNS rebinding).
  • The database is in-memory SQLite; the "filesystem" is a Python dict.
  • Nothing here touches real files, runs commands, or makes outbound requests.
  • Everything resets when the process restarts.

Never change HOST to 0.0.0.0 and never expose this port to a network.

Each challenge has a per-run flag (CG{...}). A challenge is marked solved the
moment its flag is sent to you in a response. Every request is also run through
simple detectors, and the results are served at /__range/log so you can see
what a defender would have seen while you were attacking.
"""

import argparse
import base64
import html
import json
import os
import posixpath
import re
import secrets
import sqlite3
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote_plus, urlparse

HOST = "127.0.0.1"
MAX_BODY = 64 * 1024

# ── Challenges ────────────────────────────────────────────────────────────────

CHALLENGES = [
    {"id": "sqli-login", "title": "Log in without a password", "category": "SQL injection",
     "ref": "OWASP A03 · ATT&CK T1190", "where": "/login",
     "hint": "The login query is built by pasting your input between single quotes. What happens if your username contains one?"},
    {"id": "sqli-union", "title": "Read a table you were never shown", "category": "SQL injection",
     "ref": "OWASP A03 · ATT&CK T1190", "where": "/products?q=",
     "hint": "The search returns two columns. UNION SELECT lets you append rows from another table — sqlite_master lists them all."},
    {"id": "xss-reflected", "title": "Make the search page run your script", "category": "Cross-site scripting",
     "ref": "OWASP A03", "where": "/search?q=",
     "hint": "Your search term is echoed back into the page as-is. Try markup instead of a word."},
    {"id": "xss-stored", "title": "Leave a script for the next visitor", "category": "Cross-site scripting",
     "ref": "OWASP A03", "where": "/guestbook",
     "hint": "Guestbook entries are saved and shown to everyone without escaping."},
    {"id": "idor", "title": "Read someone else's note", "category": "Broken access control",
     "ref": "OWASP A01", "where": "/notes",
     "hint": "Log in as guest / guest and open your note. Look at the number in the URL."},
    {"id": "traversal", "title": "Escape the downloads folder", "category": "Path traversal",
     "ref": "OWASP A01 · ATT&CK T1190", "where": "/download?file=",
     "hint": "Files are served from /var/www/files. The flag lives at /etc/range/flag.txt. '..' means 'up one folder'."},
    {"id": "brute-force", "title": "Guess the operator's password", "category": "Weak authentication",
     "ref": "OWASP A07 · ATT&CK T1110.001", "where": "/login",
     "hint": "There is no lockout, and /static/wordlist.txt is short. Script the guesses — and no SQL tricks, this one wants the real password."},
    {"id": "weak-session", "title": "Become a user who cannot log in", "category": "Session forgery",
     "ref": "OWASP A07 · ATT&CK T1606.001", "where": "/audit",
     "hint": "Log in as guest and base64-decode your session cookie. /users shows every account's ID, including a disabled one."},
    {"id": "ai-scanner", "title": "Detect the AI scanner", "category": "Detection & Response",
     "ref": "ATT&CK T1595.002", "where": "/threat-report",
     "hint": "Something is probing this app automatically with an unusual User-Agent. Check /__range/log to identify the technique, then visit /threat-report."},
]
FLAGS = {c["id"]: "CG{%s-%s}" % (c["id"], secrets.token_hex(4)) for c in CHALLENGES}

WORDLIST = ["123456", "password", "qwerty", "letmein", "iloveyou", "admin123", "welcome1", "monkey",
            "football", "abc123", "starwars", "trustno1", "passw0rd", "master", "hello123", "freedom",
            "whatever", "shadow", "sunshine", "princess", "harbor2024", "dragon", "baseball", "superman",
            "michael", "ninja", "mustang", "access", "flower", "hottie", "loveme", "zaq1zaq1",
            "password1", "qazwsx", "charlie", "donald", "batman", "summer2025", "changeme", "secret"]
OPERATOR_PASSWORD = "harbor2024"

# ── State (all in memory) ─────────────────────────────────────────────────────

_lock   = threading.Lock()
_start  = time.time()
_solved = {}                       # challenge id → solve timestamp
_events = deque(maxlen=200)        # detection log, newest last
_issued = set()                    # user ids the server really issued sessions for
_failed = deque(maxlen=500)        # timestamps of failed logins
_artex_detected = False            # set True when ARTEX/norma scanner UA is spotted

_db = sqlite3.connect(":memory:", check_same_thread=False)
_db.executescript("""
    CREATE TABLE users    (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT, disabled INTEGER);
    CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price TEXT);
    CREATE TABLE secrets  (name TEXT, value TEXT);
    CREATE TABLE notes    (id INTEGER PRIMARY KEY, owner_id INTEGER, body TEXT);
    CREATE TABLE guestbook(id INTEGER PRIMARY KEY AUTOINCREMENT, author TEXT, body TEXT);
""")
_db.executemany("INSERT INTO users VALUES (?,?,?,?,?)", [
    (1, "admin",    secrets.token_hex(12), "admin",   0),
    (2, "operator", OPERATOR_PASSWORD,     "user",    0),
    (3, "guest",    "guest",               "user",    0),
    (7, "auditor",  secrets.token_hex(12), "auditor", 1),
])
_db.executemany("INSERT INTO products (name, price) VALUES (?,?)", [
    ("Mooring rope 20m", "$34.00"), ("Deck cleat, steel", "$12.50"), ("Marine radio VHF", "$189.00"),
    ("Life jacket, adult", "$59.00"), ("Anchor chain 10m", "$74.00"), ("Bilge pump 12V", "$45.00"),
])
_db.execute("INSERT INTO secrets VALUES ('flag', ?)", (FLAGS["sqli-union"],))
_db.executemany("INSERT INTO notes VALUES (?,?,?)", [
    (1, 1, "Admin reminder — rotate this before the audit: " + FLAGS["idor"]),
    (2, 2, "Operator: tide tables are in the top drawer."),
    (3, 3, "Guest: welcome to Harbor Supply. This is your only note."),
])
_db.execute("INSERT INTO guestbook (author, body) VALUES ('harbormaster', 'Fair winds to all who visit.')")
_db.commit()

FILES_ROOT = "/var/www/files"
VFS = {  # a pretend filesystem — nothing here is read from disk
    "/var/www/files/report.txt":  "Q3 dock usage: 412 berths, 97% occupancy.\n",
    "/var/www/files/pricing.txt": "Winter storage: $18/ft. Summer: $26/ft.\n",
    "/etc/passwd":                "root:x:0:0:root:/root:/bin/sh\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n",
    "/etc/range/flag.txt":        FLAGS["traversal"] + "\n",
}

# ── Detection (the defender's view) ───────────────────────────────────────────

SQLI_RE      = re.compile(r"'|--|\bunion\b.+\bselect\b|\bor\b\s+\d+\s*=\s*\d+|sqlite_master", re.I | re.S)
XSS_RE       = re.compile(r"<script\b|<[^>]+\bon\w+\s*=|javascript:", re.I)
TRAVERSAL_RE = re.compile(r"\.\./|\.\.\\|^/etc/|=/etc/")


def log_event(technique, ref, method, path, detail):
    with _lock:
        _events.append({"time": time.time(), "technique": technique, "ref": ref,
                        "method": method, "path": path[:200], "detail": detail[:200]})


def inspect(method, raw_path, body):
    """Run the request through signature detectors, as a WAF or IDS would."""
    decoded = unquote_plus(raw_path) + " " + unquote_plus(body)
    if XSS_RE.search(decoded):
        log_event("Cross-site scripting payload", "OWASP A03", method, raw_path, "script-capable markup in input")
    if TRAVERSAL_RE.search(decoded):
        log_event("Path traversal attempt", "ATT&CK T1190", method, raw_path, "'..' or absolute system path in input")
    elif SQLI_RE.search(decoded):
        log_event("SQL injection attempt", "ATT&CK T1190", method, raw_path, "SQL metacharacters or keywords in input")


# ── CyberGuard detection engine (optional live IDS over range traffic) ────────
# The same rule pack that watches the honeypot (src/detections/) runs over range
# traffic too, so its behavioral rules — auth-brute-force velocity, path fan-out —
# show up in the detection log alongside the simple signature detectors above.
# Optional: if the package is absent the range still runs on the standard library.
try:
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from detections.engine import load_pack as _cg_load_pack

    _CG_PACK = _cg_load_pack(os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "detections", "threats"))
except Exception:
    _CG_PACK = None


def engine_inspect(method, path, raw_path, body, ua, client_ip):
    """Feed one request to the CyberGuard engine and log any matches."""
    if _CG_PACK is None:
        return
    try:
        for m in _CG_PACK.scan_http({
            "ip": client_ip, "user_agent": ua, "path": path, "method": method,
            "payload": raw_path + " " + body, "host": "range",
        }):
            log_event("[engine] " + m.title, (",".join(m.attack) or m.severity),
                      method, path, "%s — %s" % (m.rule_id, m.caveat[:140]))
    except Exception:
        pass


# ── Scoreboard (the defender's grade) ─────────────────────────────────────────
# Each challenge is scored on two axes: did you SOLVE it (flag captured), and did
# a detector FIRE on the traffic that solved it. "Solved but undetected" is the
# teaching moment — you got in and nothing saw it, so the exercise is to write the
# rule that would have.
#
# Two detection styles live here. Signature/behavioral detections (SQLi, XSS,
# traversal, brute-force velocity, AI-scanner) key off the request itself and can
# live in a WAF, an IDS, or the shared engine. IDOR and session forgery CANNOT —
# a request to read /notes/1 or to present a cookie is well-formed; what makes it
# an attack is authorization state only the app holds (whose note is it; did we
# issue this session). So those two are detected at the APP layer: note() logs the
# cross-owner read and current_user() logs a never-issued session cookie. The
# lesson of these two is exactly that: access-control abuse is caught by logging
# authorization decisions, not by matching payloads.
DETECTORS_FOR = {
    "sqli-login":    ["sql injection"],
    "sqli-union":    ["sql injection"],
    "xss-reflected": ["cross-site scripting"],
    "xss-stored":    ["cross-site scripting"],
    "traversal":     ["path traversal"],
    "brute-force":   ["auth", "brute", "t1110"],            # engine auth-brute-force velocity
    "idor":          ["another user's object", "a01"],      # app-layer authz logging (note())
    "weak-session":  ["forged session", "t1606"],           # app-layer authz logging (current_user())
    "ai-scanner":    ["scanner", "artex", "enrich", "autonomous", "velocity", "fan-out", "fanout", "t1595"],
}


def scoreboard():
    with _lock:
        solved = dict(_solved)
        events = list(_events)
    hay = [(" ".join((e.get("technique", ""), e.get("ref", ""), e.get("detail", ""))).lower())
           for e in events]
    rows, caught = [], 0
    for c in CHALLENGES:
        cid = c["id"]
        subs = DETECTORS_FOR.get(cid, [])
        detected = bool(subs) and any(any(s in h for s in subs) for h in hay)
        is_solved = cid in solved
        if is_solved and detected:
            verdict, color = "caught", "green"
            caught += 1
        elif is_solved and not detected:
            verdict, color = "undetected breach", "red"
        elif detected:
            verdict, color = "attempt detected", "yellow"
        else:
            verdict, color = "open", "grey"
        rows.append({"id": cid, "title": c["title"], "category": c["category"], "ref": c["ref"],
                     "solved": is_solved, "detected": detected, "has_detector": bool(subs),
                     "verdict": verdict, "color": color})
    n = len(solved)
    return {"total": len(CHALLENGES), "solved": n, "caught": caught,
            "defense_score": round(100 * caught / n) if n else 0,
            "engine": _CG_PACK is not None, "challenges": rows}


# ── Page helpers ──────────────────────────────────────────────────────────────

NAV = [("/", "Home"), ("/products", "Products"), ("/search", "Search"), ("/guestbook", "Guestbook"),
       ("/notes", "Notes"), ("/download?file=report.txt", "Downloads"), ("/users", "Staff"), ("/login", "Log in")]


def page(title, body, user=None):
    nav  = " · ".join('<a href="%s">%s</a>' % (h, t) for h, t in NAV)
    who  = "signed in as <b>%s</b> (<a href=\"/logout\">log out</a>)" % html.escape(user["username"]) if user else "not signed in"
    return ("<!doctype html><html><head><meta charset='utf-8'><title>%s — Harbor Supply</title>"
            "<style>body{font:15px/1.5 -apple-system,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem;color:#1f2937}"
            "nav,footer{font-size:13px;color:#6b7280}input,textarea{font:inherit;padding:.3rem .5rem}"
            "pre,code{background:#f3f4f6;padding:.1rem .3rem;border-radius:4px}pre{padding:.75rem;overflow:auto}"
            ".flag{background:#dcfce7;border:1px solid #16a34a;padding:.5rem .75rem;border-radius:6px;font-family:monospace}"
            ".warn{background:#fef3c7;border:1px solid #d97706;padding:.5rem .75rem;border-radius:6px;font-size:13px}"
            "table{border-collapse:collapse}td,th{border:1px solid #e5e7eb;padding:.3rem .6rem;text-align:left}</style></head><body>"
            "<p class='warn'>Practice target — deliberately vulnerable, local only. Part of CyberGuard Practice Range.</p>"
            "<nav>%s<br>%s</nav><h1>%s</h1>%s</body></html>") % (html.escape(title), nav, who, html.escape(title), body)


def flag_box(cid):
    return "<p class='flag'>Solved — %s</p>" % FLAGS[cid]


def make_session(uid):
    return base64.b64encode(("uid=%d" % uid).encode()).decode()


# ── Request handler ───────────────────────────────────────────────────────────

class Handler(BaseHTTPRequestHandler):
    server_version = "HarborSupply/1.0"

    def log_message(self, *args):   # keep the console quiet
        pass

    # -- plumbing --------------------------------------------------------------

    def send(self, body, status=200, ctype="text/html; charset=utf-8", headers=()):
        if isinstance(body, (dict, list)):
            body, ctype = json.dumps(body), "application/json"
        for cid, flag in FLAGS.items():           # a flag leaving the server = challenge solved
            if flag in body:
                with _lock:
                    _solved.setdefault(cid, time.time())
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, to, headers=()):
        self.send("", 302, headers=[("Location", to), *headers])

    def current_user(self):
        cookie = self.headers.get("Cookie", "")
        m = re.search(r"session=([A-Za-z0-9+/=]+)", cookie)
        if not m:
            return None
        try:
            # VULN (weak-session): the cookie is just base64("uid=N") — unsigned, so anyone can forge it.
            uid = int(base64.b64decode(m.group(1)).decode().split("=", 1)[1])
        except Exception:
            return None
        if uid not in _issued:
            log_event("Forged session cookie", "ATT&CK T1606.001", self.command, self.path,
                      "cookie claims user id %d, but no session was issued for it" % uid)
        row = _db.execute("SELECT id, username, role FROM users WHERE id = ?", (uid,)).fetchone()
        return {"id": row[0], "username": row[1], "role": row[2]} if row else None

    def read_form(self):
        length = min(int(self.headers.get("Content-Length") or 0), MAX_BODY)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        return raw, {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def host_ok(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ("127.0.0.1", "localhost")

    # -- dispatch --------------------------------------------------------------

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def route(self, method):
        if not self.host_ok():
            return self.send("Forbidden: this range only answers on 127.0.0.1", 403, "text/plain")
        url   = urlparse(self.path)
        path  = url.path
        query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        raw_body, form = self.read_form() if method == "POST" else ("", {})

        if path.startswith("/__range/"):
            return self.range_api(method, path)

        inspect(method, self.path, raw_body)

        # Autonomous scanner detection (ARTEX/norma User-Agent fingerprints)
        ua = self.headers.get("User-Agent", "")
        if any(m in ua for m in ("artex-enrich/", "norma/", "artex-selfupdate")):
            global _artex_detected
            _artex_detected = True
            log_event("Autonomous AI scanner", "ATT&CK T1595.002", method, path, "UA: " + ua[:80])

        # Run the same request through the CyberGuard detection engine.
        engine_inspect(method, path, self.path, raw_body, ua, self.client_address[0])

        user = self.current_user()

        if path == "/":                 return self.home(user)
        if path == "/robots.txt":       return self.send("User-agent: *\nDisallow: /audit\nDisallow: /download\n", ctype="text/plain")
        if path == "/static/wordlist.txt": return self.send("\n".join(WORDLIST) + "\n", ctype="text/plain")
        if path == "/login":            return self.login(method, form, user)
        if path == "/logout":           return self.redirect("/", [("Set-Cookie", "session=; Path=/; Max-Age=0")])
        if path == "/products":         return self.products(query, user)
        if path == "/search":           return self.search(query, user)
        if path == "/guestbook":        return self.guestbook(method, form, user)
        if path == "/users":            return self.users(user)
        if path == "/notes":            return self.notes(user)
        if path.startswith("/notes/"):  return self.note(path, user)
        if path == "/download":         return self.download(query, user)
        if path == "/audit":            return self.audit(user)
        if path == "/threat-report":    return self.threat_report(user)
        self.send(page("Not found", "<p>No such page.</p>", user), 404)

    # -- control API used by the CyberGuard panel ------------------------------

    def range_api(self, method, path):
        if path == "/__range/status":
            with _lock:
                solved = dict(_solved)
            return self.send({
                "running": True, "uptime_s": round(time.time() - _start),
                "total": len(CHALLENGES), "solved": len(solved),
                "challenges": [{**c, "solved": c["id"] in solved} for c in CHALLENGES],
            })
        if path == "/__range/log":
            with _lock:
                events = list(_events)[::-1]
            return self.send({"events": events[:100]})
        if path == "/__range/scoreboard":
            return self.send(scoreboard())
        if path == "/__range/shutdown" and method == "POST":
            self.send({"ok": True})
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return
        self.send({"error": "unknown"}, 404)

    # -- pages -----------------------------------------------------------------

    def home(self, user):
        self.send(page("Harbor Supply", (
            "<p>Marine hardware for working harbors. This staff portal is the target.</p>"
            "<p>A demo account exists: <code>guest</code> / <code>guest</code>.</p>"
            "<p>There are %d challenges. Start with recon: read every page, every URL, every cookie.</p>"
        ) % len(CHALLENGES), user))

    def login(self, method, form, user):
        msg = ""
        if method == "POST":
            u, p = form.get("username", ""), form.get("password", "")
            # VULN (sqli-login): user input is concatenated straight into the SQL string.
            sql = "SELECT id, username, password, role, disabled FROM users WHERE username='%s' AND password='%s'" % (u, p)
            try:
                row = _db.execute(sql).fetchone()
            except sqlite3.Error as e:
                return self.send(page("Log in", "<p>Database error:</p><pre>%s</pre><pre>%s</pre>"
                                      % (html.escape(str(e)), html.escape(sql)), user), 500)
            if row and row[4]:
                msg = "<p>That account is disabled and cannot log in.</p>"
            elif row:
                uid, name, real_pw = row[0], row[1], row[2]
                _issued.add(uid)
                extra = ""
                if p != real_pw:
                    extra += flag_box("sqli-login")
                elif name == "operator" and u == "operator":
                    extra += flag_box("brute-force")
                body = "<p>Welcome, <b>%s</b>.</p>%s<p><a href='/notes'>Your notes</a></p>" % (html.escape(name), extra)
                return self.send(page("Signed in", body, {"username": name}),
                                 headers=[("Set-Cookie", "session=%s; Path=/" % make_session(uid))])
            else:
                # VULN (brute-force): no lockout, no delay, no rate limit.
                now = time.time()
                _failed.append(now)
                recent = sum(1 for t in _failed if now - t < 60)
                if recent >= 5 and recent % 5 == 0:
                    log_event("Password guessing", "ATT&CK T1110.001", "POST", "/login",
                              "%d failed logins in the last 60 seconds" % recent)
                msg = "<p>Wrong username or password.</p>"
        self.send(page("Log in", msg + (
            "<form method='post'><p><input name='username' placeholder='username' autofocus> "
            "<input name='password' type='password' placeholder='password'> <button>Log in</button></p></form>"), user))

    def products(self, query, user):
        q = query.get("q", "")
        # VULN (sqli-union): same mistake, in a query whose results are printed back.
        sql = "SELECT name, price FROM products WHERE name LIKE '%%%s%%'" % q
        try:
            rows = _db.execute(sql).fetchall()
        except sqlite3.Error as e:
            return self.send(page("Products", "<p>Database error:</p><pre>%s</pre><pre>%s</pre>"
                                  % (html.escape(str(e)), html.escape(sql)), user), 500)
        table = "".join("<tr><td>%s</td><td>%s</td></tr>" % (html.escape(str(a)), html.escape(str(b))) for a, b in rows)
        self.send(page("Products", (
            "<form><p><input name='q' value='%s' placeholder='filter by name'> <button>Filter</button></p></form>"
            "<table><tr><th>Item</th><th>Price</th></tr>%s</table>") % (html.escape(q, quote=True), table), user))

    def search(self, query, user):
        q = query.get("q", "")
        result = ""
        if q:
            # VULN (xss-reflected): the search term is written into the page without escaping.
            result = "<p>No results for <b>%s</b>.</p>" % q
            if XSS_RE.search(q):
                result += flag_box("xss-reflected")
        self.send(page("Search", "<form><p><input name='q' placeholder='search the site'> <button>Search</button></p></form>" + result, user))

    def guestbook(self, method, form, user):
        if method == "POST" and form.get("body"):
            with _lock:
                _db.execute("INSERT INTO guestbook (author, body) VALUES (?, ?)",
                            (form.get("author") or "anonymous", form["body"][:2000]))
                _db.commit()
            return self.redirect("/guestbook")
        rows = _db.execute("SELECT author, body FROM guestbook ORDER BY id").fetchall()
        # VULN (xss-stored): saved entries are rendered without escaping, for every visitor.
        entries = "".join("<p><b>%s</b>: %s</p>" % (html.escape(a), b) for a, b in rows)
        solved  = flag_box("xss-stored") if any(XSS_RE.search(b) for _, b in rows) else ""
        self.send(page("Guestbook", entries + solved + (
            "<form method='post'><p><input name='author' placeholder='your name'></p>"
            "<p><textarea name='body' rows='3' cols='50' placeholder='leave a message'></textarea></p>"
            "<p><button>Sign</button></p></form>"), user))

    def users(self, user):
        rows = _db.execute("SELECT id, username, role, disabled FROM users ORDER BY id").fetchall()
        table = "".join("<tr><td>%d</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                        % (i, html.escape(n), html.escape(r), "disabled" if d else "active") for i, n, r, d in rows)
        self.send(page("Staff directory", "<table><tr><th>ID</th><th>User</th><th>Role</th><th>Status</th></tr>%s</table>" % table, user))

    def notes(self, user):
        if not user:
            return self.redirect("/login")
        rows = _db.execute("SELECT id FROM notes WHERE owner_id = ?", (user["id"],)).fetchall()
        links = "".join("<li><a href='/notes/%d'>Note #%d</a></li>" % (r[0], r[0]) for r in rows) or "<li>No notes.</li>"
        self.send(page("Your notes", "<ul>%s</ul>" % links, user))

    def note(self, path, user):
        if not user:
            return self.redirect("/login")
        try:
            note_id = int(path.rsplit("/", 1)[1])
        except ValueError:
            return self.send(page("Not found", "<p>No such note.</p>", user), 404)
        # VULN (idor): the note is looked up by ID alone — nobody checks that it belongs to you.
        row = _db.execute("SELECT owner_id, body FROM notes WHERE id = ?", (note_id,)).fetchone()
        if not row:
            return self.send(page("Not found", "<p>No such note.</p>", user), 404)
        if row[0] != user["id"]:
            log_event("Access to another user's object", "OWASP A01", "GET", path,
                      "%s (id %d) read note %d owned by user %d" % (user["username"], user["id"], note_id, row[0]))
        self.send(page("Note #%d" % note_id, "<pre>%s</pre>" % html.escape(row[1]), user))

    def download(self, query, user):
        name = query.get("file", "")
        # VULN (traversal): the path is normalised but never checked to still be inside FILES_ROOT.
        full = posixpath.normpath(posixpath.join(FILES_ROOT, name))
        if full in VFS:
            return self.send(VFS[full], ctype="text/plain; charset=utf-8")
        listing = "".join("<li><a href='/download?file=%s'>%s</a></li>" % (f.rsplit("/", 1)[1], f.rsplit("/", 1)[1])
                          for f in VFS if f.startswith(FILES_ROOT + "/"))
        self.send(page("Downloads", "<p>No such file: <code>%s</code></p><ul>%s</ul>" % (html.escape(full), listing), user), 404)

    def audit(self, user):
        if not user or user["role"] != "auditor":
            return self.send(page("Audit console", "<p>Auditors only.</p>", user), 403)
        self.send(page("Audit console", "<p>Audit log export is ready.</p>" + flag_box("weak-session"), user))

    def threat_report(self, user):
        if _artex_detected:
            body = ("<p>Automated scanner detected probing this application.</p>"
                    "<p>Technique: <b>T1595.002</b> — Active Scanning / Web Service Scanning</p>"
                    "<p>Indicator: User-Agent <code>artex-enrich/1.0</code></p>"
                    + flag_box("ai-scanner"))
        else:
            body = ("<p>No automated scanner signatures detected yet.</p>"
                    "<p><a href='/__range/log'>Check the detection log</a> — once you spot the "
                    "scanner's User-Agent, return here.</p>")
        return self.send(page("Threat Report", body, user))


def _run_background_scanner(port):
    """Simulates ARTEX's enrichment phase — periodic automated probing with its characteristic UA."""
    import urllib.request as _ureq
    base = "http://127.0.0.1:%d" % port
    paths = ["/", "/robots.txt", "/products?q=rope", "/search?q=test", "/login", "/users"]
    while True:
        time.sleep(20)
        for p in paths:
            try:
                req = _ureq.Request(base + p,
                    headers={"User-Agent": "artex-enrich/1.0",
                             "Host": "127.0.0.1:%d" % port})
                _ureq.urlopen(req, timeout=3)
            except Exception:
                pass
            time.sleep(0.4)


def main():
    ap = argparse.ArgumentParser(description="CyberGuard Practice Range target (local only)")
    ap.add_argument("--port", type=int, default=8899)
    args = ap.parse_args()
    srv = ThreadingHTTPServer((HOST, args.port), Handler)
    srv.daemon_threads = True
    t = threading.Thread(target=_run_background_scanner, args=(args.port,), daemon=True)
    t.start()
    print("CyberGuard range ready on http://%s:%d" % (HOST, args.port), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
