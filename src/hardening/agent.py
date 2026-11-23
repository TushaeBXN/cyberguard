"""Hardening agent: scan → explain (optional AI) → plan → fix one item → re-check it.

Ported from the standalone ai-security-agent and adapted for CyberGuard:
  * runs inside the CyberGuard server and uses Kerrigan for explanations,
    so nothing is sent to a cloud API
  * the AI only explains; it can't add, drop or change findings or fixes
  * fixes run one at a time, only after the user confirms in the UI, and ask
    for the admin password through the OS's own dialog
  * history lives in ~/.cyberguard/hardening.db (outside the app bundle)
"""
import asyncio
import json
import os
import sqlite3
import time
from pathlib import Path

from .checks import CHECKS
from .checks._shell import OS
from .fixes import build_plan, fix_for

DATA_DIR = Path(os.environ.get("CYBERGUARD_DATA", Path.home() / ".cyberguard"))
DB_PATH = DATA_DIR / "hardening.db"

EXPLAIN_PROMPT = """You are reviewing security findings from a hardening scan of the user's own computer.
For each finding, explain in one or two plain sentences why it matters on a personal machine,
and give one concrete recommendation. Do not invent findings and do not suggest commands.

Reply with ONLY a JSON list, one object per finding:
  [{"check": "<check from the input>", "explanation": "...", "recommendation": "..."}]

FINDINGS:
"""


def _db():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(DB_PATH))
    db.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT, "
               "created REAL, platform TEXT, findings TEXT, explanations TEXT, model TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS fixes (id INTEGER PRIMARY KEY AUTOINCREMENT, created REAL, "
               "scan_id INTEGER, module TEXT, check_name TEXT, command TEXT, ok INTEGER, output TEXT, verified INTEGER)")
    return db


async def run_checks(modules=None) -> list:
    names = [m for m in (modules or CHECKS) if m in CHECKS]
    results = await asyncio.gather(*(CHECKS[n]() for n in names), return_exceptions=True)
    findings = []
    for name, res in zip(names, results):
        if isinstance(res, Exception):
            findings.append({"module": name, "check": f"{name}_error", "severity": "info",
                             "description": f"The {name} check failed: {res}", "platform": OS})
        else:
            findings.extend(res)
    return findings


def parse_explanations(raw: str) -> dict:
    """{check: {explanation, recommendation}} from the model's reply, tolerating code fences and chatter."""
    text = (raw or "").strip()
    start, end = text.find("["), text.rfind("]")
    if start < 0 or end <= start:
        return {}
    try:
        items = json.loads(text[start:end + 1])
    except json.JSONDecodeError:
        return {}
    out = {}
    for it in items if isinstance(items, list) else []:
        if isinstance(it, dict) and isinstance(it.get("check"), str):
            out[it["check"]] = {"explanation": str(it.get("explanation", ""))[:600],
                                "recommendation": str(it.get("recommendation", ""))[:400]}
    return out


async def explain(findings: list, ask) -> tuple:
    """Ask the model to explain non-info findings. `ask(prompt) -> (reply, model)` is supplied by the server."""
    todo = [{k: f[k] for k in ("module", "check", "severity", "description")}
            for f in findings if f.get("severity") != "info"]
    if not todo or ask is None:
        return {}, None
    try:
        reply, model = await asyncio.to_thread(ask, EXPLAIN_PROMPT + json.dumps(todo, indent=1))
    except Exception as e:  # model offline: the scan is still useful without it
        return {"_error": {"explanation": str(e), "recommendation": ""}}, None
    return parse_explanations(reply), model


def _report(scan_id, created, findings, explanations, model) -> dict:
    plan = build_plan(findings)
    for item in plan:
        item.update(explanations.get(item["check"], {}))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return {"scan_id": scan_id, "created": created, "platform": OS, "items": plan, "counts": counts,
            "ai_model": model, "ai_error": explanations.get("_error", {}).get("explanation")}


async def scan(modules=None, ask=None) -> dict:
    findings = await run_checks(modules)
    explanations, model = await explain(findings, ask)
    created = time.time()
    db = _db()
    cur = db.execute("INSERT INTO scans (created, platform, findings, explanations, model) VALUES (?,?,?,?,?)",
                     (created, OS, json.dumps(findings), json.dumps(explanations), model))
    db.commit()
    scan_id = cur.lastrowid
    db.close()
    return _report(scan_id, created, findings, explanations, model)


def history(limit: int = 20) -> list:
    db = _db()
    rows = db.execute("SELECT id, created, findings, model FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    fixes = db.execute("SELECT created, scan_id, check_name, ok, verified FROM fixes ORDER BY id DESC LIMIT ?",
                       (limit,)).fetchall()
    db.close()
    out = []
    for sid, created, fj, model in rows:
        counts = {}
        for f in json.loads(fj):
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        out.append({"scan_id": sid, "created": created, "counts": counts, "ai_model": model})
    return {"scans": out, "fixes": [{"created": c, "scan_id": s, "check": k, "ok": bool(o), "verified": bool(v)}
                                     for c, s, k, o, v in fixes]}


def _applescript_quote(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


async def _run_command(command: str, admin: bool, title: str) -> tuple:
    """Run a fix. Admin fixes ask for the password through the OS dialog (never through CyberGuard)."""
    if admin and OS == "darwin":
        script = (f"do shell script {_applescript_quote(command)} with administrator privileges "
                  f"with prompt {_applescript_quote('CyberGuard wants to: ' + title)}")
        argv = ["osascript", "-e", script]
    elif admin and OS == "linux":
        argv = ["pkexec", "sh", "-c", command]
    elif admin:
        return False, f"Running admin fixes is not supported on {OS}"
    else:
        argv = ["sh", "-c", command]
    proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE,
                                                stderr=asyncio.subprocess.PIPE, stdin=asyncio.subprocess.DEVNULL)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=180)  # includes time to type the password
    except asyncio.TimeoutError:
        proc.kill()
        return False, "Timed out"
    text = (out.decode(errors="replace") + err.decode(errors="replace")).strip()
    if "User canceled" in text or "(-128)" in text or proc.returncode == 126:
        return False, "Cancelled — nothing was changed"
    return proc.returncode == 0, text[-2000:]


async def apply_fix(scan_id: int, check: str) -> dict:
    """Run the fix for one finding from a stored scan, then re-run that check to see if it worked."""
    db = _db()
    row = db.execute("SELECT findings FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not row:
        db.close()
        return {"ok": False, "error": "Unknown scan — run a new scan first"}
    finding = next((f for f in json.loads(row[0]) if f.get("check") == check), None)
    fix = fix_for(finding) if finding else None
    if not fix or fix["kind"] != "auto":
        db.close()
        return {"ok": False, "error": "No automatic fix for this finding"}

    ok, output = await _run_command(fix["command"], fix["admin"], fix["title"])
    verified = False
    if ok:
        after = await CHECKS[finding["module"]]()
        verified = not any(f.get("check") == check for f in after)
    db.execute("INSERT INTO fixes (created, scan_id, module, check_name, command, ok, output, verified) "
               "VALUES (?,?,?,?,?,?,?,?)",
               (time.time(), scan_id, finding["module"], check, fix["command"], int(ok), output, int(verified)))
    db.commit()
    db.close()
    return {"ok": ok, "verified": verified, "output": output, "title": fix["title"], "backup": fix.get("backup")}
