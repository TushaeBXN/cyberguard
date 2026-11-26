#!/usr/bin/env python3
"""
CyberGuard AI backend — FastAPI server on localhost:7432.
Killed when Electron closes.

Endpoints:
  POST /chat   { message, history } → { reply, blocked, model }
  GET  /status → { model, memory_count, uptime_s }
  POST /hunt   { path } → { findings, risk_score }
"""

import sys
import os
import time
import json
import asyncio
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).parent.parent / ".env")

DB_HOST = os.environ.get("DB_HOST", "127.0.0.1")
DB_PORT = int(os.environ.get("DB_PORT", 3306))
DB_USER = os.environ.get("DB_USER", "root")
DB_PASS = os.environ.get("DB_PASS", "")
DB_NAME = os.environ.get("DB_NAME", "kerrigan_db")
# Honeypots listen on loopback unless you opt in (e.g. HONEYPOT_BIND=0.0.0.0 on an isolated VM).
HONEYPOT_BIND = os.environ.get("HONEYPOT_BIND", "127.0.0.1")

# Everything below is off unless switched on in .env.
def _flag(name):
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")

HONEYPOT_EXTRA       = _flag("HONEYPOT_EXTRA")        # FTP 2121, SMTP 2525, RDP 3389
CYBERGUARD_AUTOBLOCK = _flag("CYBERGUARD_AUTOBLOCK")  # block honeypot attackers in pf (run setup_pf.sh first)
CYBERGUARD_FUZZER    = _flag("CYBERGUARD_FUZZER")     # background EvolutionaryLoop fuzzer
ALERT_EMAIL          = os.environ.get("ALERT_EMAIL", "").strip()   # + RESEND_API_KEY for email alerts

# ── Add kerrigan-fantasma to path ─────────────────────────────────────────────
KERRIGAN_DIR = os.environ.get("KERRIGAN_PATH", str(Path(__file__).parent))
sys.path.insert(0, KERRIGAN_DIR)
os.chdir(KERRIGAN_DIR)

import re
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from contextlib import asynccontextmanager
import uvicorn

# ── Lazy kerrigan imports (don't crash if deps missing) ──────────────────────
try:
    from router.abathur import Abathur
    from verifier.overmind import Overmind
    from memory.creep import Creep
    KERRIGAN_AVAILABLE = True
except Exception as e:
    print(f"[Server] AI modules not fully available: {e}")
    KERRIGAN_AVAILABLE = False

try:
    import ollama as _ollama
    OLLAMA_AVAILABLE = True
except ImportError:
    OLLAMA_AVAILABLE = False

# Magnitude (OpenAI-compatible, localhost:10240) — primary inference backend for trained Kerrigan
MAGNITUDE_BASE = os.environ.get("MAGNITUDE_BASE", "http://localhost:10240/v1")
MAGNITUDE_KEY  = os.environ.get("MAGNITUDE_KEY", "magnitude")  # any non-empty string
try:
    from openai import OpenAI as _OpenAI
    _magnitude_client = _OpenAI(api_key=MAGNITUDE_KEY, base_url=MAGNITUDE_BASE)
    MAGNITUDE_AVAILABLE = True
except ImportError:
    _magnitude_client = None
    MAGNITUDE_AVAILABLE = False

@asynccontextmanager
async def lifespan(app):
    _init()
    _ensure_tables()
    _ensure_conversations_table()
    asyncio.create_task(_ssh_honeypot())
    asyncio.create_task(_web_honeypot())
    asyncio.create_task(_db_honeypot())
    if HONEYPOT_EXTRA:
        asyncio.create_task(_ftp_honeypot())
        asyncio.create_task(_smtp_honeypot())
        asyncio.create_task(_rdp_honeypot())
    if CYBERGUARD_FUZZER:
        _start_fuzzer()
    print("CyberGuard AI server ready", flush=True)
    yield

app       = FastAPI(title="CyberGuard AI Server", lifespan=lifespan)

# ── Security: API token, host check, target allowlist ────────────────────────
import hmac, ipaddress, secrets, socket
from urllib.parse import urlparse
from starlette.middleware.trustedhost import TrustedHostMiddleware

# The Electron main process generates a random token per launch and passes it in
# via the environment. If it is missing we generate one nobody knows, so the
# server fails closed instead of running unauthenticated.
API_TOKEN = os.environ.get("CYBERGUARD_API_TOKEN") or secrets.token_urlsafe(32)
if not os.environ.get("CYBERGUARD_API_TOKEN"):
    print("[Server] CYBERGUARD_API_TOKEN not set - all requests will be rejected. "
          "Set it to a long random string to use the server standalone.", file=sys.stderr)

# Blocks DNS-rebinding: browsers can't talk to us under an attacker-controlled name.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

@app.middleware("http")
async def _require_token(request: Request, call_next):
    supplied = request.headers.get("x-cyberguard-token", "")
    if not hmac.compare_digest(supplied.encode(), API_TOKEN.encode()):
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    return await call_next(request)

# Active-testing endpoints (port scan, TLS check, header check) may only touch
# networks you list here. Default: loopback + private ranges only.
# Example: CYBERGUARD_ALLOWED_TARGETS="10.0.0.0/8,192.168.1.0/24,myhost.example.com"
_DEFAULT_ALLOWED = ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12",
                    "192.168.0.0/16", "fc00::/7"]
_ALLOWED_NETS, _ALLOWED_NAMES = [], set()
for _item in [x.strip() for x in os.environ.get("CYBERGUARD_ALLOWED_TARGETS", "").split(",") if x.strip()] or _DEFAULT_ALLOWED:
    try:
        _ALLOWED_NETS.append(ipaddress.ip_network(_item, strict=False))
    except ValueError:
        _ALLOWED_NAMES.add(_item.lower())

def _require_allowed_target(host: str):
    """Raise 403 unless every address `host` resolves to is in the allowlist."""
    host = (host or "").strip().strip("[]")
    if not host or host.startswith("-") or len(host) > 253 or not re.fullmatch(r"[A-Za-z0-9.:_-]+", host):
        raise HTTPException(400, "invalid target")
    if host.lower() in _ALLOWED_NAMES:
        return
    try:
        addrs = {ai[4][0] for ai in socket.getaddrinfo(host, None)}
    except socket.gaierror:
        raise HTTPException(400, "target does not resolve")
    for a in addrs:
        ip = ipaddress.ip_address(a.split("%")[0])
        if not any(ip in n for n in _ALLOWED_NETS):
            raise HTTPException(403, f"{host} is outside CYBERGUARD_ALLOWED_TARGETS")
_start    = time.time()
_router   = None
_overmind = None
_memory   = None
# Model name in Magnitude catalog — set to your GGUF filename (without extension) after export
# Until trained model is ready, falls back to Ollama deepseek-coder:6.7b
_model         = os.environ.get("KERRIGAN_MODEL", "kerrigan-fantasma-q4_k_m")
_fallback_model = "kerrigan"

# ── MySQL direct connection ────────────────────────────────────────────────────
import hashlib

def _get_db():
    try:
        import mysql.connector
        return mysql.connector.connect(
            host=DB_HOST, port=DB_PORT,
            user=DB_USER, password=DB_PASS, database=DB_NAME
        )
    except Exception as e:
        print(f"[DB] MySQL unavailable: {e}")
        return None

def _ensure_tables():
    conn = _get_db()
    if not conn: return
    try:
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS honeypot_events (
                id            INT AUTO_INCREMENT PRIMARY KEY,
                honeypot_type VARCHAR(16) NOT NULL,
                attacker_ip   VARCHAR(64) NOT NULL,
                attacker_port INT,
                payload       TEXT,
                created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_type (honeypot_type),
                INDEX idx_ip   (attacker_ip),
                INDEX idx_time (created_at)
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS crashes (
                id             INT AUTO_INCREMENT PRIMARY KEY,
                crash_type     VARCHAR(64),
                `signal`       VARCHAR(16),
                exploitability VARCHAR(16),
                created_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_type (crash_type)
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                id            INT AUTO_INCREMENT PRIMARY KEY,
                session_id    VARCHAR(64) NOT NULL,
                target        VARCHAR(256),
                total_crashes INT DEFAULT 0,
                status        VARCHAR(32),
                started_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_sid (session_id)
            )
        """)
        conn.commit()
    except Exception as e:
        print(f"[DB] table setup error: {e}")
    finally:
        conn.close()

# ── Auto-block (pf) and email alerts — both opt-in ────────────────────────────
import threading, subprocess, html as _html
from ipaddress import ip_address as _ip_address, ip_network as _ip_network

_PF_HELPER   = "/usr/local/libexec/cyberguard-pf"   # installed by setup_pf.sh
_NEVER_BLOCK = [_ip_network(x.strip(), strict=False)
                for x in os.environ.get("CYBERGUARD_NEVER_BLOCK", "").split(",") if x.strip()]
_SUBNET_THRESHOLD = int(os.environ.get("CYBERGUARD_SUBNET_THRESHOLD", "3") or 0)
_seen_ips: set = set()
_subnet_ips: dict = {}        # "/24" -> set of distinct attacker IPs
_blocked_subnets: set = set()
_alert_lock = threading.Lock()

def _blockable(ip: str) -> bool:
    """Only public IPv4 addresses that aren't on the never-block list."""
    try:
        a = _ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and a.is_global and not any(a in n for n in _NEVER_BLOCK)

def _pf(*args):
    """Run the setup_pf.sh helper non-interactively. Returns (ok, output)."""
    if not Path(_PF_HELPER).exists():
        return False, "pf helper not installed - run: sudo bash setup_pf.sh"
    try:
        r = subprocess.run(["sudo", "-n", _PF_HELPER, *args], capture_output=True, text=True, timeout=10)
        return r.returncode == 0, (r.stdout or r.stderr).strip()
    except Exception as e:
        return False, str(e)

def _block_and_alert(honeypot_type, ip, port, payload, first_hit):
    blocked = False
    if CYBERGUARD_AUTOBLOCK and _blockable(ip):
        blocked, out = _pf("add", ip)
        print(f"[Firewall] {'Blocked' if blocked else 'Block failed for'} {ip}{'' if blocked else ': ' + out}", flush=True)
        if _SUBNET_THRESHOLD > 0:
            prefix = str(_ip_network(f"{ip}/24", strict=False))
            with _alert_lock:
                _subnet_ips.setdefault(prefix, set()).add(ip)
                hit = len(_subnet_ips[prefix]) >= _SUBNET_THRESHOLD and prefix not in _blocked_subnets
                if hit:
                    _blocked_subnets.add(prefix)
            if hit:
                ok, out = _pf("add", prefix)
                print(f"[Firewall] Subnet {prefix}: {'blocked' if ok else out}", flush=True)
    if first_hit and ALERT_EMAIL and os.environ.get("RESEND_API_KEY"):
        _send_alert(honeypot_type, ip, port, payload, blocked)

def _send_alert(honeypot_type, ip, port, payload, blocked):
    """Email on the first hit from a new IP (Resend API, via requests)."""
    import requests
    e = _html.escape
    body = (f"<h2>Honeypot alert</h2><table>"
            f"<tr><td><b>Type</b></td><td>{e(str(honeypot_type))}</td></tr>"
            f"<tr><td><b>Attacker</b></td><td>{e(str(ip))}:{int(port or 0)}</td></tr>"
            f"<tr><td><b>Payload</b></td><td><code>{e(str(payload)[:400])}</code></td></tr></table>"
            f"<p>{'Blocked in pf.' if blocked else 'Not blocked (auto-block off, private address, or block failed).'}</p>")
    try:
        r = requests.post("https://api.resend.com/emails", timeout=10,
                          headers={"Authorization": f"Bearer {os.environ['RESEND_API_KEY']}"},
                          json={"from": os.environ.get("ALERT_FROM", "CyberGuard <onboarding@resend.dev>"),
                                "to": [ALERT_EMAIL],
                                "subject": f"[CyberGuard] New attacker {ip} on {honeypot_type}",
                                "html": body})
        print(f"[Alert] email {'sent' if r.ok else 'failed: HTTP ' + str(r.status_code)} for {ip}", flush=True)
    except Exception as ex:
        print(f"[Alert] email failed: {ex}", flush=True)

def _log_honeypot(honeypot_type, attacker_ip, attacker_port, payload=""):
    with _alert_lock:
        first_hit = attacker_ip not in _seen_ips
        _seen_ips.add(attacker_ip)
    if CYBERGUARD_AUTOBLOCK or (first_hit and ALERT_EMAIL):
        threading.Thread(target=_block_and_alert, daemon=True,
                         args=(honeypot_type, attacker_ip, attacker_port, payload, first_hit)).start()
    conn = _get_db()
    if not conn: return
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO honeypot_events (honeypot_type, attacker_ip, attacker_port, payload) VALUES (%s,%s,%s,%s)",
            (honeypot_type, attacker_ip, int(attacker_port or 0), payload[:1000])
        )
        conn.commit()
        # Auto-feed into Kerrigan memory
        _save_memory_to_db(
            f"Honeypot hit [{honeypot_type}]: attacker {attacker_ip}:{attacker_port} — {payload[:200]}",
            expert="honeypot",
            tags=f"honeypot,{honeypot_type},{attacker_ip}"
        )
    except Exception as e:
        print(f"[DB] honeypot log error: {e}")
    finally:
        conn.close()

def _ensure_conversations_table():
    conn = _get_db()
    if not conn: return
    try:
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS conversations (
                id         INT AUTO_INCREMENT PRIMARY KEY,
                conv_id    VARCHAR(32) NOT NULL,
                role       VARCHAR(16) NOT NULL,
                content    TEXT NOT NULL,
                model      VARCHAR(64),
                blocked    TINYINT(1) DEFAULT 0,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_conv (conv_id),
                INDEX idx_created (created_at)
            )
        """)
        conn.commit()
    except Exception as e:
        print(f"[DB] Table create error: {e}")
    finally:
        conn.close()

def _save_to_db(conv_id, role, content, model=None, blocked=False):
    conn = _get_db()
    if not conn: return
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO conversations (conv_id, role, content, model, blocked) VALUES (%s,%s,%s,%s,%s)",
            (conv_id, role, content, model, int(blocked))
        )
        conn.commit()
    except Exception as e:
        print(f"[DB] Save error: {e}")
    finally:
        conn.close()

def _save_memory_to_db(content, expert="cyberguard_chat", tags=None):
    conn = _get_db()
    if not conn: return
    try:
        mem_id = hashlib.md5(content.encode()).hexdigest()
        cur = conn.cursor()
        cur.execute(
            "INSERT IGNORE INTO memories (memory_id, content, expert, tags, created_at) VALUES (%s,%s,%s,%s,NOW())",
            (mem_id, content, expert, tags)
        )
        conn.commit()
    except Exception as e:
        print(f"[DB] Memory save error: {e}")
    finally:
        conn.close()


def _init():
    global _router, _overmind, _memory
    if not KERRIGAN_AVAILABLE:
        return
    try:
        _overmind = Overmind()
    except Exception as e:
        print(f"[Server] Overmind init error: {e}")
    try:
        _memory = Creep()
    except Exception as e:
        print(f"[Server] Creep init error: {e}")
    try:
        _router = Abathur()
    except Exception as e:
        print(f"[Server] Abathur init error: {e}")


# ── Routes ────────────────────────────────────────────────────────────────────

# ── Real Honeypots ─────────────────────────────────────────────────────────────

SSH_BANNER = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"
HTTP_TRAP  = b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.41\r\nContent-Length: 0\r\n\r\n"
MYSQL_GREETING = (
    b"\x4a\x00\x00\x00"
    b"\x0a"
    b"8.0.32\x00"
    b"\x01\x00\x00\x00"
    b"\x52\x7d\x1f\x29\x65\x43\x41\x48\x00"
    b"\xff\xf7"
    b"\x21"
    b"\x02\x00"
    b"\xff\x81"
    b"\x15"
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    b"\x7e\x31\x3e\x1c\x58\x58\x36\x73\x6a\x49\x5a\x55\x00"
    b"mysql_native_password\x00"
)

async def _ssh_honeypot(host=HONEYPOT_BIND, port=2222):
    async def handle(reader, writer):
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        ip, p = peer[0], peer[1]
        try:
            writer.write(SSH_BANNER)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(512), timeout=10)
            payload = data.decode("utf-8", errors="replace").strip()
        except Exception:
            payload = ""
        finally:
            writer.close()
        print(f"[Honeypot-SSH] {ip}:{p} — {repr(payload[:80])}")
        _log_honeypot("ssh", ip, p, payload)
    try:
        srv = await asyncio.start_server(handle, host, port)
        print(f"[Honeypot] SSH listening on {port}", flush=True)
        async with srv:
            await srv.serve_forever()
    except Exception as e:
        print(f"[Honeypot] SSH failed on {port}: {e}")

_web_rate: dict = {}   # ip → list[float] — timestamps of last 60 s (async, no lock needed)
_ARTEX_UAS = ("artex-enrich/", "norma/", "artex-selfupdate")

# ── Detection pack ────────────────────────────────────────────────────────────
# Data-driven threat detection (src/detections/). Loaded once; matched against
# every honeypot hit. Degrades to a no-op if the package is unavailable so the
# server still starts.
try:
    from detections.engine import load_pack as _load_pack
    _detpack = _load_pack(Path(__file__).parent / "detections" / "threats")
    print(f"[detections] loaded {len(_detpack.rules())} rules "
          f"across {len(_detpack.threats)} threat profile(s)", flush=True)
except Exception as e:
    _detpack = None
    print(f"[detections] disabled: {e}")

from collections import deque


# ── Security-tools reference corpus (src/data/ai_security_tools_corpus.jsonl) ──
# A curated list of open-source AI security tools. When a chat message is about one
# of their areas, the best matches are added to Kerrigan's context.
def _load_tools_corpus():
    path = Path(__file__).parent / "data" / "ai_security_tools_corpus.jsonl"
    out = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except ValueError:
                continue
            words = {w for t in d.get("tags", []) for w in re.split(r"[^a-z0-9]+", str(t).lower()) if len(w) > 2}
            words |= {w for w in re.split(r"[^a-z0-9]+", str(d.get("category", "")).lower()) if len(w) > 2}
            out.append((d, str(d.get("name", "")).lower(), words))
    except OSError as e:
        print(f"[Server] tools corpus unavailable: {e}")
    return out

_TOOLS = _load_tools_corpus()


def _tools_context(message: str, limit: int = 3) -> str:
    msg = message.lower()
    words = set(re.split(r"[^a-z0-9]+", msg))
    scored = []
    for d, name, tags in _TOOLS:
        score = (5 if name and len(name) > 3 and name in msg else 0) + len(words & tags)
        if score >= 2:
            scored.append((score, d))
    scored.sort(key=lambda x: -x[0])
    return "\n".join(
        f"- {d.get('name')} ({d.get('repo')}, licence: {d.get('license')}): {d.get('description')} "
        f"Use: {d.get('use_case', '')} Fit: {d.get('kerrigan_relevance', '')}"
        for _, d in scored[:limit]
    )


_det_matches: deque = deque(maxlen=200)  # most-recent live matches, newest last


def _run_detections(event: dict):
    """Match one observed event against the pack and record any hits. Never
    raises into the honeypot hot path."""
    if not _detpack:
        return []
    try:
        hits = _detpack.scan_http(event)
    except Exception as e:  # pragma: no cover - defensive
        print(f"[detections] scan error: {e}")
        return []
    for m in hits:
        _det_matches.append(m.as_dict())
    return hits

async def _web_honeypot(host=HONEYPOT_BIND, port=8080):
    async def handle(reader, writer):
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        ip, p = peer[0], peer[1]
        payload = ""
        first_line = ""
        try:
            data = await asyncio.wait_for(reader.read(2048), timeout=10)
            payload = data.decode("utf-8", errors="replace")
            first_line = payload.split("\n")[0].strip()
            writer.write(HTTP_TRAP)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

        # ARTEX/norma scanner detection via User-Agent
        ua_line = next((l for l in payload.split("\n") if l.lower().startswith("user-agent:")), "")
        ua = ua_line.split(":", 1)[1].strip() if ":" in ua_line else ""
        request_path = first_line.split(" ")[1] if len(first_line.split(" ")) > 1 else ""
        method = first_line.split(" ")[0] if first_line else ""
        is_artex = any(m in ua_line for m in _ARTEX_UAS)

        # Detection pack: match this hit against every loaded threat profile. The
        # engine owns the behavioral windows (velocity/fan-out), so its matches
        # supersede the hand-rolled rate counter below for threat attribution.
        det_hits = _run_detections({
            "ip": ip, "user_agent": ua, "path": request_path, "method": method,
            "payload": payload, "host": "honeypot:web",
        })
        for m in det_hits:
            print(f"[detections] {m.severity.upper()} {m.threat}/{m.rule_id} "
                  f"({','.join(m.attack)}) from {ip}")
            _log_honeypot(f"detect_{m.threat}", ip, p,
                          f"[{m.severity}] {m.title} ({m.rule_id}; {','.join(m.attack)})")

        # Rate tracking — flag bursts regardless of UA
        now = time.time()
        _web_rate.setdefault(ip, [])
        _web_rate[ip] = [t for t in _web_rate[ip] if now - t < 60]
        _web_rate[ip].append(now)
        rate = len(_web_rate[ip])

        if det_hits:
            pass  # already logged above with ATT&CK attribution
        elif is_artex:
            detail = f"ARTEX/norma scanner — {ua_line.strip()[:100]}"
            print(f"[Honeypot-Web] {ip}:{p} ARTEX — {ua_line.strip()[:80]}")
            _log_honeypot("web_artex", ip, p, detail)
        elif rate >= 10:
            detail = f"Rapid scan {rate} req/min — {first_line[:80]}"
            print(f"[Honeypot-Web] {ip}:{p} rapid scan ({rate}/min)")
            _log_honeypot("web_scan", ip, p, detail)
        else:
            print(f"[Honeypot-Web] {ip}:{p} — {first_line[:120]}")
            _log_honeypot("web", ip, p, first_line)
    try:
        srv = await asyncio.start_server(handle, host, port)
        print(f"[Honeypot] Web listening on {port}", flush=True)
        async with srv:
            await srv.serve_forever()
    except Exception as e:
        print(f"[Honeypot] Web failed on {port}: {e}")

async def _db_honeypot(host=HONEYPOT_BIND, port=3307):
    async def handle(reader, writer):
        peer = writer.get_extra_info("peername") or ("unknown", 0)
        ip, p = peer[0], peer[1]
        try:
            writer.write(MYSQL_GREETING)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(512), timeout=10)
            payload = data.hex()[:120]
        except Exception:
            payload = ""
        finally:
            writer.close()
        print(f"[Honeypot-DB] {ip}:{p} — {payload}")
        _log_honeypot("database", ip, p, payload)
    try:
        srv = await asyncio.start_server(handle, host, port)
        print(f"[Honeypot] Database listening on {port}", flush=True)
        async with srv:
            await srv.serve_forever()
    except Exception as e:
        print(f"[Honeypot] Database failed on {port}: {e}")

FTP_BANNER  = b"220 ProFTPD 1.3.6 Server (FTP) [::]\r\n"
SMTP_BANNER = b"220 mail.example.internal ESMTP Postfix (Ubuntu)\r\n"
SMTP_EHLO   = b"250-mail.example.internal\r\n250-SIZE 52428800\r\n250-STARTTLS\r\n250 AUTH LOGIN PLAIN\r\n"
RDP_NACK    = bytes([0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
                     0x02, 0x01, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00])

async def _serve_honeypot(name, port, handle, host=HONEYPOT_BIND):
    try:
        srv = await asyncio.start_server(handle, host, port)
        print(f"[Honeypot] {name} listening on {host}:{port}", flush=True)
        async with srv:
            await srv.serve_forever()
    except Exception as e:
        print(f"[Honeypot] {name} failed on {port}: {e}")

async def _ftp_honeypot(port=2121):
    async def handle(reader, writer):
        ip, p = (writer.get_extra_info("peername") or ("unknown", 0))[:2]
        try:
            writer.write(FTP_BANNER); await writer.drain()
            payload = (await asyncio.wait_for(reader.read(512), timeout=15)).decode("utf-8", "replace").strip()
        except Exception:
            payload = ""
        finally:
            writer.close()
        _log_honeypot("ftp", ip, p, payload)
    await _serve_honeypot("FTP", port, handle)

async def _smtp_honeypot(port=2525):
    async def handle(reader, writer):
        ip, p = (writer.get_extra_info("peername") or ("unknown", 0))[:2]
        lines = []
        try:
            writer.write(SMTP_BANNER); await writer.drain()
            for _ in range(3):   # capture EHLO + AUTH attempts
                line = await asyncio.wait_for(reader.readline(), timeout=10)
                if not line:
                    break
                text = line.decode("utf-8", "replace").strip()
                lines.append(text)
                writer.write(SMTP_EHLO if text.upper().startswith(("EHLO", "HELO")) else b"250 OK\r\n")
                await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
        _log_honeypot("smtp", ip, p, " | ".join(lines))
    await _serve_honeypot("SMTP", port, handle)

async def _rdp_honeypot(port=3389):
    async def handle(reader, writer):
        ip, p = (writer.get_extra_info("peername") or ("unknown", 0))[:2]
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=10)
            writer.write(RDP_NACK); await writer.drain()
            payload = data.hex()[:160]
        except Exception:
            payload = ""
        finally:
            writer.close()
        _log_honeypot("rdp", ip, p, payload)
    await _serve_honeypot("RDP", port, handle)


@app.post("/chat")
async def chat(request: Request):
    body    = await request.json()
    message     = body.get("message", "")
    history     = body.get("history", [])
    system_ctx  = body.get("system_context", "")

    # Safety gate first
    if _overmind:
        try:
            verdict = _overmind.verify(message, query=message)
            if not verdict.passed:
                return JSONResponse({"reply": f"[Blocked by Overmind: {verdict.reason}]", "blocked": True, "model": "overmind"})
        except Exception as e:
            print(f"[Overmind] verify error: {e}", flush=True)

    # Retrieve relevant memory
    mem_context = ""
    if _memory:
        try:
            mem_context = _memory.build_context(message)
        except Exception:
            pass

    # Build prompt — matches Kerrigan's trained SYSTEM_PROMPT + live telemetry injection
    system = (
        "You are Kerrigan-Fantasma — security research AI, Anthos Intelligence, Winston-Salem NC. "
        "Built by Brian Tushae Thomas. Running inside CyberGuard AI on this machine.\n\n"
        "Personality: Direct. Efficient. Dry wit when the moment earns it. No hedging, no filler. "
        "If you know something, say it clean. If you don't know something for certain, look it up.\n\n"
        "You have DIRECT ACCESS to this machine's live security telemetry — it is injected below. "
        "NEVER say you lack real-time data. You have it. Answer specifically about THIS machine.\n\n"
        "Tools available: web_search, shell, cve_lookup, file_read, python, nmap, searchsploit, "
        "sigma_gen, yara_gen, whois, rea, zbt.\n\n"
        "Routing: reason from training for methodology and theory; use web_search for live CVE status, "
        "current threat intel, or anything time-sensitive you're not certain about; "
        "use cve_lookup for known CVE IDs; combine both when you need fresh data AND deep analysis."
    )
    system += (
        "\n\n=== KNOWN THREAT: ARTEX AUTONOMOUS PENTESTER ===\n"
        "ARTEX (github.com/jiwoochris/artex-global) is an LLM multi-agent autonomous pentest framework "
        "based on Autumn-27/ARTEX. Architecture: planner + up to 3 parallel workers sharing a PostgreSQL "
        "asset/exploration graph. Chain: goal → planner → worker recon → exploit/auth attack.\n"
        "NETWORK FINGERPRINTS: UA 'artex-enrich/1.0' (enrichment phase), 'norma/0.4' (norma SDK default), "
        "'artex-selfupdate' (self-update); control port :8787; recording MITM proxy at 127.0.0.1:8788.\n"
        "HOST FORENSICS: PostgreSQL tables exploration_nodes, assets, companies, activity, agent_prompts; "
        "guard marker in audit log; data dirs traffic/_ca/, traffic/_index/, traffic/_blobs/, tasks/, transcripts/.\n"
        "BEHAVIOR: rapid same-source multi-stage probing — enumeration → service probe → auth — within ~10 min; "
        "no built-in rate limit; LLM-varied payloads make static signatures alone unreliable.\n"
        "ATT&CK: T1595 Active Scanning, T1046 Service Discovery, T1190 Exploit Public-Facing App, "
        "T1110 Brute Force, T1557 AiTM (MITM proxy), T1059 Command/Script Interpreter.\n"
        "DETECTION & DEFENSE: behavior-mode WAF + SIEM same-source correlation over 10-min window; "
        "adaptive rate limiting + MFA on all auth paths; hunt artex-enrich/norma UAs in access logs; "
        "scan internal hosts for open ports 8787/8788; cross-ref exposed services with CISA KEV; "
        "server-side authz to block IDOR; never expose secrets in responses or logs. "
        "ARTEX ships its own Sigma + Suricata rules at detections/sigma/ and detections/suricata/.\n"
        "=== END ARTEX KNOWLEDGE ==="
    )
    tools_ctx = _tools_context(message)
    if tools_ctx:
        system += "\n\n=== RELEVANT OPEN-SOURCE SECURITY TOOLS ===\n" + tools_ctx + "\n=== END TOOLS ==="
    if system_ctx:
        system += "\n\n=== LIVE SYSTEM STATE ===\n" + system_ctx + "\n=== END SYSTEM STATE ==="
    if mem_context:
        system += "\n\n=== PRIOR FINDINGS ===\n" + mem_context + "\n=== END PRIOR FINDINGS ==="

    messages = [{"role": "system", "content": system}]
    for h in history[-6:]:  # last 3 turns
        messages.append({"role": h["role"], "content": h["content"]})
    messages.append({"role": "user", "content": message})

    # Generate a stable conversation ID from the first user message
    conv_id = hashlib.md5(message[:64].encode()).hexdigest()[:16]

    # Save user message to MySQL
    _save_to_db(conv_id, "user", message, model=_model)

    # Call Magnitude (trained Kerrigan) → fallback to Ollama → error
    active_model = _model
    reply = None

    if MAGNITUDE_AVAILABLE:
        try:
            resp = _magnitude_client.chat.completions.create(
                model=_model,
                messages=messages,
                temperature=0.6,
                top_p=0.95,
                max_tokens=2048,
            )
            reply = resp.choices[0].message.content
        except Exception as e:
            # Magnitude not running or model not loaded — fall through to Ollama
            print(f"[Magnitude] {e} — falling back to Ollama", flush=True)

    if reply is None and OLLAMA_AVAILABLE:
        active_model = _fallback_model
        if _router is not None:   # Abathur picks the best installed expert model
            try:
                active_model = _router.route(message).model or _fallback_model
            except Exception:
                pass
        try:
            resp = _ollama.chat(model=active_model, messages=messages)
            reply = resp["message"]["content"]
        except Exception as e:
            print(f"[Ollama] chat error: {e}", flush=True)
            reply = f"[Ollama error. Is Ollama running with {active_model}? Details are in the server log.]"

    # Screen the model's answer too — gate() blocks or annotates unsafe output.
    if _overmind and reply:
        try:
            reply, _ = _overmind.gate(reply, query=message)
        except Exception:
            pass

    if reply is None:
        reply = (
            "[Kerrigan offline. Start Magnitude: magnitude run kerrigan-fantasma-q4_k_m.gguf "
            "or install Ollama as a fallback.]"
        )

    # Save assistant reply to MySQL
    _save_to_db(conv_id, "assistant", reply, model=active_model)

    # Save as memory entry so it appears in Memories tab
    _save_memory_to_db(
        f"Q: {message}\nA: {reply[:400]}",
        expert="cyberguard_chat",
        tags="chat,cyberguard"
    )

    # Store to ChromaDB if available
    if _memory:
        try:
            _memory.tag_response(query=message, response=reply, expert="cyberguard_chat")
        except Exception:
            pass

    return JSONResponse({"reply": reply, "blocked": False, "model": active_model})


@app.get("/status")
async def status():
    mem_count = 0
    if _memory:
        try:
            mem_count = _memory.count()
        except Exception:
            pass
    # Check if Magnitude is actually serving (ping models list)
    magnitude_live = False
    if MAGNITUDE_AVAILABLE:
        try:
            _magnitude_client.models.list()
            magnitude_live = True
        except Exception:
            pass

    return {
        "model":          _model,
        "fallback_model": _fallback_model,
        "memory_count":   mem_count,
        "uptime_s":       round(time.time() - _start, 1),
        "ai_ok":          KERRIGAN_AVAILABLE,
        "magnitude_ok":   magnitude_live,
        "ollama_ok":      OLLAMA_AVAILABLE,
        "backend":        "magnitude" if magnitude_live else ("ollama" if OLLAMA_AVAILABLE else "none"),
        "features": {
            "honeypot_bind":  HONEYPOT_BIND,
            "honeypot_extra": HONEYPOT_EXTRA,
            "autoblock":      CYBERGUARD_AUTOBLOCK,
            "pf_helper":      Path(_PF_HELPER).exists(),
            "email_alerts":   bool(ALERT_EMAIL and os.environ.get("RESEND_API_KEY")),
            "fuzzer":         CYBERGUARD_FUZZER,
        },
    }


@app.post("/hunt")
async def hunt(request: Request):
    body       = await request.json()
    target_path = os.path.expanduser(str(body.get("path") or "~/Downloads"))
    if not os.path.isdir(target_path):
        return {"error": f"Not a folder: {target_path}", "findings": [], "risk_score": 0}
    try:
        from loop.hunter import ThreatHunter
        hunter   = ThreatHunter(target_path)
        findings = hunter.scan()
        return {
            "findings":   [f.to_dict() for f in findings[:50]],
            "risk_score": hunter.risk_score(),
            "total":      len(findings),
        }
    except Exception as e:
        return {"error": str(e), "findings": [], "risk_score": 0}


# ── System Hardening (ported from ai-security-agent) ──────────────────────────

import hardening

def _hardening_ask(prompt):
    """Local-model completion for hardening explanations: Magnitude, then Ollama. Returns (text, model)."""
    messages = [{"role": "user", "content": prompt}]
    if MAGNITUDE_AVAILABLE:
        try:
            resp = _magnitude_client.chat.completions.create(model=_model, messages=messages,
                                                             temperature=0.2, max_tokens=2048)
            return resp.choices[0].message.content, _model
        except Exception:
            pass
    if OLLAMA_AVAILABLE:
        resp = _ollama.chat(model=_fallback_model, messages=messages)
        return resp["message"]["content"], _fallback_model
    raise RuntimeError("No local model running (start Magnitude or Ollama)")

@app.post("/hardening/scan")
async def hardening_scan(request: Request):
    body = await request.json()
    return await hardening.scan(body.get("modules"), _hardening_ask if body.get("explain", True) else None)

@app.get("/hardening/history")
async def hardening_history(limit: int = 20):
    return hardening.history(limit)

@app.post("/hardening/fix")
async def hardening_fix(request: Request):
    body = await request.json()
    return await hardening.apply_fix(int(body.get("scan_id", 0)), str(body.get("check", "")))


# ── Real Pen Testing ──────────────────────────────────────────────────────────

@app.get("/pentest/headers")
async def pentest_headers(url: str = "http://localhost"):
    import requests as req
    results = []
    _u = urlparse(url)
    if _u.scheme not in ("http", "https") or not _u.hostname:
        raise HTTPException(400, "url must be http(s)")
    _require_allowed_target(_u.hostname)
    try:
        # verify=False: this tool inspects headers on self-signed lab hosts.
        # Redirects are not followed so a response can't bounce us off-allowlist.
        r = req.get(url, timeout=5, verify=False, allow_redirects=False)
        headers = r.headers
        checks = [
            ("Strict-Transport-Security", "HSTS", "Forces HTTPS connections"),
            ("X-Frame-Options", "Clickjacking", "Prevents iframe embedding"),
            ("X-Content-Type-Options", "MIME Sniff", "Blocks MIME type sniffing"),
            ("Content-Security-Policy", "CSP", "Controls resource loading"),
            ("X-XSS-Protection", "XSS Filter", "Legacy XSS filter"),
            ("Referrer-Policy", "Referrer", "Controls referrer info"),
            ("Permissions-Policy", "Permissions", "Controls browser features"),
        ]
        for hdr, name, desc in checks:
            present = hdr in headers
            results.append({
                "header": hdr, "name": name, "desc": desc,
                "present": present, "value": headers.get(hdr, ""),
                "status": "pass" if present else "fail"
            })
        return {"url": url, "status_code": r.status_code, "checks": results, "server": headers.get("Server","unknown")}
    except Exception as e:
        return {"url": url, "error": str(e), "checks": results}


@app.post("/pentest/portscan")
async def pentest_portscan(request: Request):
    body   = await request.json()
    target = body.get("target", "127.0.0.1")
    _require_allowed_target(target)
    ports  = body.get("ports") or [21,22,23,25,53,80,443,3306,3307,5432,6379,8080,8443,27017]
    if (not isinstance(ports, list) or len(ports) > 100
            or not all(isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535 for p in ports)):
        raise HTTPException(400, "ports must be a list of up to 100 integers in 1-65535")
    open_ports = []
    async def check(port):
        try:
            conn = asyncio.open_connection(target, port)
            r, w = await asyncio.wait_for(conn, timeout=1.0)
            banner = ""
            try: banner = (await asyncio.wait_for(r.read(256), timeout=1.0)).decode("utf-8","replace").strip()[:80]
            except: pass
            w.close()
            return {"port": port, "state": "open", "banner": banner}
        except: return {"port": port, "state": "closed", "banner": ""}
    results = await asyncio.gather(*[check(p) for p in ports])
    open_ports = [r for r in results if r["state"] == "open"]
    return {"target": target, "scanned": len(ports), "open": open_ports, "open_count": len(open_ports)}


@app.get("/pentest/ssl")
async def pentest_ssl(host: str = "localhost", port: int = 443):
    import subprocess
    _require_allowed_target(host)
    if not 1 <= port <= 65535:
        raise HTTPException(400, "invalid port")
    try:
        cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-brief"]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=8,
                          input="Q\n")
        output = r.stdout + r.stderr
        checks = []
        checks.append({"check":"Connection","status":"pass" if "CONNECTED" in output else "fail","detail":""})
        checks.append({"check":"TLS 1.3","status":"pass" if "TLSv1.3" in output else "warn","detail":output.split("Protocol")[1][:20].strip() if "Protocol" in output else ""})
        checks.append({"check":"Certificate","status":"pass" if "Verification" in output else "warn","detail":""})
        for weak in ["RC4","DES","NULL","EXPORT","MD5","SSLv2","SSLv3"]:
            if weak in output:
                checks.append({"check":f"Weak cipher: {weak}","status":"fail","detail":f"{weak} detected in negotiation"})
        return {"host": host, "port": port, "checks": checks, "raw": output[:500]}
    except Exception as e:
        return {"host": host, "port": port, "checks": [], "error": str(e)}


@app.get("/pentest/ssh-audit")
async def pentest_ssh_audit():
    import subprocess, glob
    results = []
    ssh_dir = Path.home() / ".ssh"
    if not ssh_dir.exists():
        return {"keys": [], "error": "No ~/.ssh directory found"}
    for f in ssh_dir.iterdir():
        if f.suffix in (".pub",) or f.name in ("known_hosts","authorized_keys","config"):
            continue
        if not f.is_file(): continue
        try:
            r = subprocess.run(["ssh-keygen","-l","-f",str(f)], capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                parts = r.stdout.strip().split()
                bits = int(parts[0]) if parts else 0
                key_type = parts[-1].strip("()") if parts else "unknown"
                status = "pass" if bits >= 3072 or key_type in ("ED25519","ECDSA") else "warn" if bits >= 2048 else "fail"
                results.append({"file": f.name, "bits": bits, "type": key_type, "status": status,
                               "fingerprint": parts[1] if len(parts)>1 else ""})
        except Exception as e:
            results.append({"file": f.name, "bits": 0, "type": "unknown", "status": "warn", "error": str(e)})
    pub_keys = list(ssh_dir.glob("*.pub"))
    return {"keys": results, "key_count": len(results), "pubkey_count": len(pub_keys), "ssh_dir": str(ssh_dir)}


# ── Real Network Map ───────────────────────────────────────────────────────────

@app.get("/network/arp")
async def network_arp():
    import subprocess, re
    try:
        r = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=10)
        devices = []
        for line in r.stdout.splitlines():
            m = re.match(r'\?\s+\(([^)]+)\)\s+at\s+(\S+)\s+on\s+(\S+)', line)
            if not m: continue
            ip, mac, iface = m.group(1), m.group(2), m.group(3)
            if mac == "(incomplete)": continue
            devices.append({"ip": ip, "mac": mac, "interface": iface, "name": ip})
        return {"devices": devices, "count": len(devices)}
    except Exception as e:
        return {"devices": [], "error": str(e)}

@app.get("/network/routes")
async def network_routes():
    import subprocess, re
    try:
        r = subprocess.run(["netstat", "-rn"], capture_output=True, text=True, timeout=10)
        routes = []
        for line in r.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and re.match(r'\d+\.\d+', parts[0]):
                routes.append({"destination": parts[0], "gateway": parts[1], "flags": parts[2], "interface": parts[3] if len(parts)>3 else ""})
        return {"routes": routes[:30]}
    except Exception as e:
        return {"routes": [], "error": str(e)}


# ── Real CVE Lookup ────────────────────────────────────────────────────────────

@app.get("/scan/cve")
async def scan_cve(q: str = "macos"):
    import requests as req
    try:
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        hdrs = {"User-Agent": "CyberGuardAI/1.0"}
        # NVD returns oldest-first and has no sort option, so ask for the count
        # first and then fetch the last page to get the newest CVEs.
        r = req.get(url, params={"keywordSearch": q, "resultsPerPage": 1}, timeout=15, headers=hdrs)
        r.raise_for_status()
        data = r.json()
        total = data.get("totalResults", 0)
        if total > 1:
            r = req.get(url, params={"keywordSearch": q, "resultsPerPage": 10,
                                     "startIndex": max(0, total - 10)}, timeout=15, headers=hdrs)
            r.raise_for_status()
            data = r.json()
        vulns = []
        for item in reversed(data.get("vulnerabilities", [])):
            cve  = item.get("cve", {})
            cvss = 0
            metrics = cve.get("metrics", {})
            for key in ["cvssMetricV31","cvssMetricV30","cvssMetricV40","cvssMetricV2"]:
                if key in metrics and metrics[key]:
                    cvss = metrics[key][0].get("cvssData",{}).get("baseScore", 0)
                    break
            desc = ""
            for d in cve.get("descriptions", []):
                if d.get("lang") == "en": desc = d.get("value",""); break
            vulns.append({
                "id": cve.get("id",""),
                "score": cvss,
                "severity": "critical" if cvss>=9 else "high" if cvss>=7 else "medium" if cvss>=4 else "low",
                "description": desc[:200],
                "published": cve.get("published","")[:10],
            })
        return {"query": q, "total": total, "vulns": vulns}
    except Exception as e:
        return {"query": q, "total": 0, "vulns": [], "error": str(e)}


# ── Real AI Patcher Status ─────────────────────────────────────────────────────

@app.get("/patcher/status")
async def patcher_status():
    import glob
    stage4_count = len(list(Path(KERRIGAN_DIR).glob("data/stage4/*.jsonl")))
    stage4_examples = 0
    for f in Path(KERRIGAN_DIR).glob("data/stage4/*.jsonl"):
        try: stage4_examples += sum(1 for _ in open(f))
        except: pass
    adaptive_rules = 0
    adaptive_path = Path(KERRIGAN_DIR) / "data" / "adaptive_defense.jsonl"
    if adaptive_path.exists():
        try: adaptive_rules = sum(1 for _ in open(adaptive_path))
        except: pass
    conn = _get_db()
    db_crashes, db_sessions, total_crashes = 0, 0, 0
    if conn:
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT COUNT(*) as n FROM crashes")
            db_crashes = cur.fetchone()["n"]
            cur.execute("SELECT COUNT(*) as n FROM sessions")
            db_sessions = cur.fetchone()["n"]
            cur.execute("SELECT COALESCE(SUM(total_crashes),0) as n FROM sessions")
            total_crashes = cur.fetchone()["n"] or 0
        except: pass
        finally: conn.close()
    pqc_ok = (Path(KERRIGAN_DIR) / "keys").exists()
    return {
        "stage4_files": stage4_count,
        "stage4_examples": stage4_examples,
        "adaptive_rules": adaptive_rules,
        "db_crashes": db_crashes,
        "db_sessions": db_sessions,
        "total_crashes_found": int(total_crashes),
        "pqc_keys_exist": pqc_ok,
        "kerrigan_available": KERRIGAN_AVAILABLE,
        **_fuzzer_snapshot(),
    }


@app.get("/honeypot/counts")
async def honeypot_counts():
    conn = _get_db()
    if not conn:
        return {"ssh": 0, "web": 0, "database": 0, "ftp": 0, "smtp": 0, "rdp": 0, "total": 0, "recent": []}
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("""
            SELECT honeypot_type, COUNT(*) as cnt
            FROM honeypot_events GROUP BY honeypot_type
        """)
        rows = {r["honeypot_type"]: r["cnt"] for r in cur.fetchall()}
        cur.execute("""
            SELECT honeypot_type, attacker_ip, attacker_port, payload, created_at
            FROM honeypot_events ORDER BY created_at DESC LIMIT 20
        """)
        recent = cur.fetchall()
        for r in recent:
            if r.get("created_at"): r["created_at"] = r["created_at"].isoformat()
        return {
            "ssh":      rows.get("ssh", 0),
            "web":      rows.get("web", 0),
            "database": rows.get("database", 0),
            "ftp":      rows.get("ftp", 0),
            "smtp":     rows.get("smtp", 0),
            "rdp":      rows.get("rdp", 0),
            "total":    sum(rows.values()),
            "recent":   recent,
            "subnets_blocked": len(_blocked_subnets),
        }
    except Exception as e:
        print(f"[DB] honeypot counts error: {e}", flush=True)
        return {"ssh": 0, "web": 0, "database": 0, "ftp": 0, "smtp": 0, "rdp": 0,
                "total": 0, "recent": [], "error": "honeypot database unavailable"}
    finally:
        conn.close()


@app.get("/db/conversations")
async def db_conversations(limit: int = 50):
    try:
        import mysql.connector
        conn = mysql.connector.connect(
            host=DB_HOST, port=DB_PORT,
            user=DB_USER, password=DB_PASS, database=DB_NAME
        )
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM conversations ORDER BY created_at DESC LIMIT %s", (limit,))
        rows = cur.fetchall()
        conn.close()
        for r in rows:
            if r.get("created_at"): r["created_at"] = r["created_at"].isoformat()
        return {"conversations": rows}
    except Exception as e:
        return {"conversations": [], "error": str(e)}


@app.get("/db/memories")
async def db_memories(limit: int = 20, offset: int = 0):
    try:
        import mysql.connector
        conn = mysql.connector.connect(
            host=DB_HOST, port=DB_PORT,
            user=DB_USER, password=DB_PASS, database=DB_NAME
        )
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id, content, expert, tags, created_at FROM memories ORDER BY created_at DESC LIMIT %s OFFSET %s", (limit, offset))
        rows = cur.fetchall()
        cur.execute("SELECT COUNT(*) as total FROM memories")
        total = cur.fetchone()["total"]
        conn.close()
        for r in rows:
            if r.get("created_at"):
                r["created_at"] = r["created_at"].isoformat()
        return {"memories": rows, "total": total}
    except Exception as e:
        return {"memories": [], "total": 0, "error": str(e)}

@app.get("/db/crashes")
async def db_crashes(limit: int = 20):
    try:
        import mysql.connector
        conn = mysql.connector.connect(
            host=DB_HOST, port=DB_PORT,
            user=DB_USER, password=DB_PASS, database=DB_NAME
        )
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM crashes ORDER BY created_at DESC LIMIT %s", (limit,))
        rows = cur.fetchall()
        conn.close()
        for r in rows:
            if r.get("created_at"):
                r["created_at"] = r["created_at"].isoformat()
        return {"crashes": rows}
    except Exception as e:
        return {"crashes": [], "error": str(e)}

@app.get("/db/sessions")
async def db_sessions(limit: int = 10):
    try:
        import mysql.connector
        conn = mysql.connector.connect(
            host=DB_HOST, port=DB_PORT,
            user=DB_USER, password=DB_PASS, database=DB_NAME
        )
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM sessions ORDER BY started_at DESC LIMIT %s", (limit,))
        rows = cur.fetchall()
        conn.close()
        for r in rows:
            for k in ["started_at","ended_at"]:
                if r.get(k): r[k] = r[k].isoformat()
        return {"sessions": rows}
    except Exception as e:
        return {"sessions": [], "error": str(e)}


# ── Firewall (pf) block list ──────────────────────────────────────────────────

@app.get("/firewall/blocked")
async def firewall_blocked():
    ok, out = await asyncio.to_thread(_pf, "show")
    ips = [l.strip() for l in out.splitlines() if l.strip()] if ok else []
    return {"autoblock": CYBERGUARD_AUTOBLOCK, "pf_active": ok, "blocked_ips": ips,
            "blocked_count": len(ips), "error": None if ok else out}

@app.delete("/firewall/blocked/{ip}")
async def firewall_unblock(ip: str):
    try:
        _ip_network(ip, strict=False)
    except ValueError:
        return JSONResponse({"error": "invalid address"}, status_code=400)
    ok, out = await asyncio.to_thread(_pf, "delete", ip)
    return {"unblocked": ip, "success": ok, "error": None if ok else out}


# ── Background fuzzer (CYBERGUARD_FUZZER=1) ───────────────────────────────────
_fuzzer_lock  = threading.Lock()
_fuzzer_state = {"running": False, "phase": "off", "target": "", "crashes": 0,
                 "iterations": 0, "started": None, "last_event": ""}
_FUZZ_TARGETS = ["HTTP request parser", "DNS packet parser", "SSH protocol parser", "ZIP file parser",
                 "JSON parser", "XML parser", "TLS/SSL handshake parser", "PDF file parser"]

def _fuzzer_snapshot():
    with _fuzzer_lock:
        f = dict(_fuzzer_state)
    return {"fuzzer_running": f["running"], "fuzzer_phase": f["phase"], "fuzzer_target": f["target"],
            "fuzzer_iteration": f["iterations"], "fuzzer_crashes": f["crashes"],
            "fuzzer_last_event": f["last_event"],
            "fuzzer_uptime": int(time.time() - f["started"]) if f["started"] else 0}

def _set_phase(phase, event="", target=""):
    with _fuzzer_lock:
        _fuzzer_state["phase"] = phase
        if event:  _fuzzer_state["last_event"] = event
        if target: _fuzzer_state["target"] = target

def _fuzzer_loop():
    try:
        from loop.evolution import EvolutionaryLoop
    except Exception as e:
        _set_phase("off", f"import failed: {e}")
        print(f"[Fuzzer] cannot import EvolutionaryLoop: {e}", flush=True)
        return
    with _fuzzer_lock:
        _fuzzer_state.update(running=True, started=time.time())
    n = 0
    while True:
        target = _FUZZ_TARGETS[n % len(_FUZZ_TARGETS)]
        n += 1
        try:
            _set_phase("generating", f"generating harness for {target}", target)
            loop = EvolutionaryLoop(n_fuzz=30, max_retries=2, seed=n)
            orig_compile, orig_fuzz = loop.compiler.compile, loop.fuzzer.fuzz
            def compile_with_phase(*a, **k):
                _set_phase("compiling", "compiling harness"); return orig_compile(*a, **k)
            def fuzz_with_phase(*a, **k):
                _set_phase("fuzzing", f"fuzzing {target}"); return orig_fuzz(*a, **k)
            loop.compiler.compile, loop.fuzzer.fuzz = compile_with_phase, fuzz_with_phase
            session = loop.run(target, iterations=3)
            conn = _get_db()
            if conn:
                try:
                    cur = conn.cursor()
                    for crash in session.all_crashes:
                        cur.execute("INSERT INTO crashes (crash_type, `signal`, exploitability) VALUES (%s,%s,%s)",
                                    (getattr(crash.crash_type, "value", str(crash.crash_type)),
                                     str(getattr(crash, "signal", "")), crash.exploitability))
                    cur.execute("INSERT INTO sessions (session_id, target, total_crashes, status) VALUES (%s,%s,%s,%s)",
                                (f"auto_{int(time.time())}", target, len(session.all_crashes), "complete"))
                    conn.commit()
                except Exception as e:
                    print(f"[Fuzzer] DB write error: {e}", flush=True)
                finally:
                    conn.close()
            with _fuzzer_lock:
                _fuzzer_state["crashes"] += len(session.all_crashes)
                _fuzzer_state["iterations"] += len(session.iterations)
            _set_phase("resting", f"{len(session.all_crashes)} crash(es) on {target}")
            time.sleep(10)
        except Exception as e:
            _set_phase("error", f"error: {str(e)[:80]}")
            print(f"[Fuzzer] loop error: {e}", flush=True)
            time.sleep(30)

def _start_fuzzer():
    if not KERRIGAN_AVAILABLE:
        print("[Fuzzer] kerrigan modules not available - not starting", flush=True)
        return
    threading.Thread(target=_fuzzer_loop, daemon=True, name="fuzzer-loop").start()


# ── Detection pack API ──────────────────────────────────────────────────────

@app.get("/detections/rules")
async def detections_rules():
    """Every loaded rule, for the IDS/IPS panel."""
    if not _detpack:
        return {"rules": [], "error": "detection pack unavailable"}
    return {"rules": _detpack.rules()}

@app.get("/detections/threats")
async def detections_threats():
    """One summary per adversary, with its response playbook and references."""
    if not _detpack:
        return {"threats": [], "error": "detection pack unavailable"}
    return {"threats": _detpack.threat_summary()}

@app.get("/detections/matches")
async def detections_matches(limit: int = 50):
    """The most recent live matches (newest first)."""
    items = list(_det_matches)[-max(1, min(limit, 200)):]
    items.reverse()
    return {"matches": items}

@app.post("/detections/scan")
async def detections_scan(request: Request):
    """Match a single event supplied by the caller — lets the Practice Range (or
    a test) feed traffic through the same engine the honeypot uses."""
    if not _detpack:
        return JSONResponse({"error": "detection pack unavailable"}, status_code=503)
    body = await request.json()
    event = {k: body.get(k, "") for k in ("ip", "user_agent", "path", "method", "payload", "host")}
    hits = _run_detections(event)
    return {"matches": [m.as_dict() for m in hits]}


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=7432, log_level="warning")
