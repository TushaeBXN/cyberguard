#!/usr/bin/env python3
"""
CyberGuard detection engine — a small, dependency-free rule engine that turns
threat profiles (one JSON file per adversary in detections/threats/) into live
matches against events: honeypot hits, Practice Range traffic, or any HTTP event
the app can observe.

Design goals:
  * Stdlib only. It imports cleanly with no FastAPI/Ollama/DB present, so it can
    be unit-tested and run on its own (`python3 -m src.detections.engine`).
  * Rules live in data files, not code. Adding a threat is adding a JSON file;
    changing a signature never touches Python.
  * Honest by construction. Every indicator carries a `caveat`, because static
    strings (User-Agents, filenames, ports) are operator-configurable and their
    ABSENCE never means safety. This mirrors the discipline of the upstream ARTEX
    defense pack the first profile is ported from.
  * Two detection layers:
      - atomic indicators (a string/UA/path/port) — cheap, brittle, high-FP-risk;
      - behaviors (velocity, fan-out) — stateful, harder for an attacker to hide.

This file is the engine only. The adversary knowledge is in threats/*.json.
"""

from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Iterable

THREATS_DIR = Path(__file__).parent / "threats"

# Kinds an atomic indicator may use. http.* read a field of the event; `string`
# scans the raw payload; `port` is a host indicator we never match from network
# traffic (it is surfaced for host-triage, not alerted on inbound events).
_HTTP_FIELD = {
    "http.user-agent": "user_agent",
    "http.path": "path",
    "http.header": "payload",
    "http.method": "method",
}
_HOST_ONLY_KINDS = {"port", "host.file", "host.table", "host.port"}


@dataclass
class Match:
    """One rule firing against one event. Carries everything the UI and a
    responder need: what fired, how sure to be, the ATT&CK mapping, and the
    caveat that keeps a hit a lead rather than an attribution."""
    threat: str
    threat_name: str
    rule_id: str
    layer: str  # "indicator" | "behavior"
    title: str
    severity: str  # low | medium | high | critical
    attack: list[str]
    caveat: str
    source: str
    matched_value: str
    attacker_ip: str = ""
    ts: float = field(default_factory=time.time)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _match_string(mode: str, needle: str, haystack: str) -> bool:
    if not haystack:
        return False
    if mode == "exact":
        return needle == haystack
    if mode == "prefix":
        return haystack.startswith(needle)
    if mode == "regex":
        try:
            return re.search(needle, haystack) is not None
        except re.error:
            return False
    # default: case-insensitive substring
    return needle.lower() in haystack.lower()


class _BehaviorState:
    """Per-rule sliding-window state for stateful detections. Thread-safe so the
    async honeypot and the sync HTTP handlers can share one engine."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # velocity: rule_id -> ip -> [timestamps]
        self._vel: dict[str, dict[str, list[float]]] = {}
        # fanout: rule_id -> ip -> {host: last_ts}
        self._fan: dict[str, dict[str, dict[str, float]]] = {}

    def velocity(self, rule_id: str, ip: str, window_s: float, now: float) -> int:
        with self._lock:
            per_ip = self._vel.setdefault(rule_id, {})
            hits = [t for t in per_ip.get(ip, []) if now - t < window_s]
            hits.append(now)
            per_ip[ip] = hits
            return len(hits)

    def fanout(self, rule_id: str, ip: str, host: str, window_s: float, now: float) -> int:
        with self._lock:
            per_ip = self._fan.setdefault(rule_id, {})
            hosts = {h: t for h, t in per_ip.get(ip, {}).items() if now - t < window_s}
            if host:
                hosts[host] = now
            per_ip[ip] = hosts
            return len(hosts)


class Pack:
    """A loaded set of threat profiles plus the behavioral state they need."""

    def __init__(self, threats: list[dict[str, Any]]):
        self.threats = threats
        self._state = _BehaviorState()

    # ---- introspection (for the /detections/rules endpoint & the UI) ----
    def rules(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for t in self.threats:
            for ind in t.get("indicators", []):
                out.append({
                    "threat": t["id"], "threat_name": t.get("name", t["id"]),
                    "rule_id": ind["id"], "layer": "indicator",
                    "kind": ind["kind"], "severity": ind.get("severity", "medium"),
                    "attack": ind.get("attack", t.get("attack", [])),
                    "host_only": ind["kind"] in _HOST_ONLY_KINDS,
                    "caveat": ind.get("caveat", ""), "source": ind.get("source", ""),
                })
            for beh in t.get("behaviors", []):
                out.append({
                    "threat": t["id"], "threat_name": t.get("name", t["id"]),
                    "rule_id": beh["id"], "layer": "behavior",
                    "kind": beh["kind"], "severity": beh.get("severity", "high"),
                    "attack": beh.get("attack", t.get("attack", [])),
                    "host_only": False,
                    "caveat": beh.get("caveat", ""), "source": beh.get("source", ""),
                })
        return out

    def threat_summary(self) -> list[dict[str, Any]]:
        return [{
            "id": t["id"], "name": t.get("name", t["id"]),
            "family": t.get("family", ""), "attack": t.get("attack", []),
            "summary": t.get("summary", ""), "response": t.get("response", []),
            "references": t.get("references", []),
            "indicator_count": len(t.get("indicators", [])),
            "behavior_count": len(t.get("behaviors", [])),
        } for t in self.threats]

    # ---- the hot path ----
    def scan_http(self, event: dict[str, Any]) -> list[Match]:
        """Match one HTTP-ish event. event keys (all optional):
        ip, user_agent, path, method, payload, host, ts."""
        now = float(event.get("ts") or time.time())
        ip = str(event.get("ip", ""))
        host = str(event.get("host", ""))
        payload = str(event.get("payload", ""))
        matches: list[Match] = []

        for t in self.threats:
            tid, tname = t["id"], t.get("name", t["id"])
            tattack = t.get("attack", [])

            # atomic indicators
            for ind in t.get("indicators", []):
                kind = ind["kind"]
                if kind in _HOST_ONLY_KINDS:
                    continue  # host-triage only, never alerted from traffic
                mode = ind.get("match", "substring")
                value = str(ind.get("value", ""))
                if kind in _HTTP_FIELD:
                    hay = str(event.get(_HTTP_FIELD[kind], "")) or payload
                elif kind == "string":
                    hay = payload
                else:
                    continue
                if _match_string(mode, value, hay):
                    matches.append(Match(
                        threat=tid, threat_name=tname, rule_id=ind["id"],
                        layer="indicator", title=ind.get("title", ind["id"]),
                        severity=ind.get("severity", "medium"),
                        attack=ind.get("attack", tattack),
                        caveat=ind.get("caveat", ""), source=ind.get("source", ""),
                        matched_value=value, attacker_ip=ip, ts=now,
                    ))

            # behaviors (stateful). A behavior may gate on a `when` substring so
            # that e.g. a velocity rule only counts the adversary's own probes.
            for beh in t.get("behaviors", []):
                when = beh.get("when")
                if when:
                    field_name = _HTTP_FIELD.get(beh.get("when_field", "http.user-agent"), "user_agent")
                    hay = str(event.get(field_name, "")) or payload
                    if not _match_string(beh.get("when_match", "prefix"), str(when), hay):
                        continue
                kind = beh["kind"]
                window = float(beh.get("window_s", 60))
                threshold = int(beh.get("threshold", 10))
                if kind == "velocity":
                    count = self._state.velocity(beh["id"], ip, window, now)
                    if count >= threshold:
                        matches.append(Match(
                            threat=tid, threat_name=tname, rule_id=beh["id"],
                            layer="behavior", title=beh.get("title", beh["id"]),
                            severity=beh.get("severity", "high"),
                            attack=beh.get("attack", tattack),
                            caveat=beh.get("caveat", ""), source=beh.get("source", ""),
                            matched_value=f"{count} events/{int(window)}s from {ip}",
                            attacker_ip=ip, ts=now,
                        ))
                elif kind == "fanout":
                    # Breadth across distinct values of `over` (default: host).
                    # `over: http.path` catches recon breadth from a source that
                    # never self-identifies; `over: http.method`, a port field,
                    # or any raw event key also work.
                    over = beh.get("over", "host")
                    if over in _HTTP_FIELD:
                        item = str(event.get(_HTTP_FIELD[over], ""))
                    elif over == "host":
                        item = host
                    else:
                        item = str(event.get(over, ""))
                    count = self._state.fanout(beh["id"], ip, item, window, now)
                    if count >= threshold:
                        matches.append(Match(
                            threat=tid, threat_name=tname, rule_id=beh["id"],
                            layer="behavior", title=beh.get("title", beh["id"]),
                            severity=beh.get("severity", "high"),
                            attack=beh.get("attack", tattack),
                            caveat=beh.get("caveat", ""), source=beh.get("source", ""),
                            matched_value=f"{count} distinct hosts from {ip}/{int(window)}s",
                            attacker_ip=ip, ts=now,
                        ))
        return matches


def load_pack(threats_dir: Path | str = THREATS_DIR) -> Pack:
    """Load every threats/*.json. A malformed file is skipped with a warning
    rather than taking the whole engine down."""
    threats: list[dict[str, Any]] = []
    d = Path(threats_dir)
    for fp in sorted(d.glob("*.json")):
        try:
            data = json.loads(fp.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("id"):
                threats.append(data)
        except Exception as e:  # pragma: no cover - defensive
            print(f"[detections] skipping {fp.name}: {e}")
    return Pack(threats)


# --------------------------------------------------------------------------- #
# Self-test: runs on synthetic events, no app, no network, no DB.
# `python3 -m src.detections.engine` (or `python3 src/detections/engine.py`).
# --------------------------------------------------------------------------- #
def selftest() -> int:
    pack = load_pack()
    assert pack.threats, "no threat profiles loaded"
    failures = 0

    def check(name: str, cond: bool) -> None:
        nonlocal failures
        print(f"  [{'PASS' if cond else 'FAIL'}] {name}")
        if not cond:
            failures += 1

    # 1. atomic UA indicator fires
    m = pack.scan_http({"ip": "10.0.0.9", "user_agent": "artex-enrich/1.0", "host": "a"})
    check("artex-enrich UA matched", any(x.rule_id == "enrich-user-agent" for x in m))
    check("match carries ATT&CK id", any(x.attack for x in m))
    check("match carries caveat", all(x.caveat for x in m))

    # 2. benign UA does not fire
    m = pack.scan_http({"ip": "10.0.0.8", "user_agent": "Mozilla/5.0", "host": "a"})
    check("benign UA silent", not any(x.layer == "indicator" for x in m))

    # 3. velocity behavior fires after the threshold, gated on the ARTEX UA
    fired = False
    for i in range(12):
        ms = pack.scan_http({"ip": "10.0.0.7", "user_agent": "artex-enrich/1.0",
                             "host": f"h{i}", "ts": time.time()})
        if any(x.rule_id == "enrich-scan-velocity" for x in ms):
            fired = True
    check("scan-velocity behavior fired", fired)

    # 4. fan-out behavior: one IP, many hosts
    fired = False
    for i in range(10):
        ms = pack.scan_http({"ip": "10.0.0.6", "user_agent": "artex-enrich/1.0",
                             "host": f"target{i}.lan", "ts": time.time()})
        if any(x.rule_id == "enrich-fanout" for x in ms):
            fired = True
    check("enrich-fanout behavior fired", fired)

    # 5. host-only indicator never fires from traffic
    m = pack.scan_http({"ip": "1.2.3.4", "payload": "8787", "host": "a"})
    check("host-only port indicator not alerted from traffic",
          not any(x.rule_id == "server-listen-port" for x in m))

    # 6. model-agnostic path fan-out fires without any attacker self-ID
    if any(t["id"] == "autonomous-ai-operator" for t in pack.threats):
        fired = False
        for i in range(16):
            ms = pack.scan_http({"ip": "203.0.113.5", "user_agent": "Mozilla/5.0",
                                 "path": f"/probe/{i}", "host": "app", "ts": time.time()})
            if any(x.rule_id == "recon-path-fanout" for x in ms):
                fired = True
        check("recon-path-fanout fired on an unidentified source", fired)

    print(f"\n{len(pack.rules())} rules across {len(pack.threats)} threat profile(s).")
    print("SELFTEST:", "OK" if failures == 0 else f"{failures} FAILURE(S)")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(selftest())
