"""
ai_tools.py — the function-calling toolset CyberGuard exposes to any model.

This is what makes a plugged-in model useful instead of just chatty: it can
call these tools to get real answers. The set is deliberately small, local,
and READ-ONLY. Nothing here runs a shell, writes files, kills processes, or
touches the network except the already-public NVD CVE lookup. Dangerous
actions (hardening fixes, process kill) stay behind the Electron-only IPC
gates and are intentionally NOT model-callable.

Each tool is declared once in OpenAI function-calling schema (also accepted by
Ollama and most OpenAI-compatible servers) and dispatched by name.
"""

from __future__ import annotations

from typing import Any, Callable

# Tool name → (schema, handler). Handlers take a kwargs dict, return JSON-safe.
_REGISTRY: dict[str, tuple[dict, Callable[[dict], Any]]] = {}


def tool(schema: dict):
    def deco(fn: Callable[[dict], Any]):
        _REGISTRY[schema["function"]["name"]] = (schema, fn)
        return fn
    return deco


# ── cve_lookup ─────────────────────────────────────────────────────────────────

@tool({
    "type": "function",
    "function": {
        "name": "cve_lookup",
        "description": "Look up recent CVEs from the NVD (National Vulnerability "
                       "Database) by keyword. Use for current vulnerability status, "
                       "a product/vendor, or a specific CVE id.",
        "parameters": {
            "type": "object",
            "properties": {
                "query": {"type": "string",
                          "description": "Keyword, product name, or CVE id, e.g. 'openssl' or 'CVE-2024-3094'."}
            },
            "required": ["query"],
        },
    },
})
def _cve_lookup(args: dict) -> Any:
    import requests
    q = str(args.get("query", "")).strip()[:120]
    if not q:
        return {"error": "query is required"}
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    hdrs = {"User-Agent": "CyberGuardAI/1.0"}
    try:
        r = requests.get(url, params={"keywordSearch": q, "resultsPerPage": 1},
                         timeout=15, headers=hdrs)
        r.raise_for_status()
        total = r.json().get("totalResults", 0)
        if total > 1:
            r = requests.get(url, params={"keywordSearch": q, "resultsPerPage": 10,
                                          "startIndex": max(0, total - 10)},
                             timeout=15, headers=hdrs)
            r.raise_for_status()
        out = []
        for item in reversed(r.json().get("vulnerabilities", [])):
            cve = item.get("cve", {})
            score = 0
            for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
                if cve.get("metrics", {}).get(k):
                    score = cve["metrics"][k][0].get("cvssData", {}).get("baseScore", 0)
                    break
            desc = next((d["value"] for d in cve.get("descriptions", [])
                         if d.get("lang") == "en"), "")
            out.append({"id": cve.get("id", ""), "score": score,
                        "published": cve.get("published", "")[:10],
                        "description": desc[:240]})
        return {"query": q, "total": total, "results": out}
    except Exception as e:
        return {"error": str(e)}


# ── threat_pack_info ─────────────────────────────────────────────────────────

@tool({
    "type": "function",
    "function": {
        "name": "threat_pack_info",
        "description": "Summarize CyberGuard's loaded detection pack: which "
                       "adversary profiles and ATT&CK techniques it can detect. "
                       "Use to answer 'what can you detect' / 'do you know about X'.",
        "parameters": {"type": "object", "properties": {}},
    },
})
def _threat_pack_info(args: dict) -> Any:
    try:
        from detections.engine import load_pack
    except Exception as e:
        return {"error": f"detection pack unavailable: {e}"}
    try:
        pack = load_pack()
        return {"threats": pack.threat_summary()}
    except Exception as e:
        return {"error": str(e)}


# ── system_telemetry ─────────────────────────────────────────────────────────
# Populated per-request by the server (live telemetry it already collects), so
# the model can pull it on demand instead of it always bloating the prompt.

_telemetry_provider: Callable[[], dict] | None = None


def set_telemetry_provider(fn: Callable[[], dict]) -> None:
    global _telemetry_provider
    _telemetry_provider = fn


@tool({
    "type": "function",
    "function": {
        "name": "system_telemetry",
        "description": "Get this machine's current security telemetry snapshot "
                       "(CPU, memory, open ports, active connections, recent "
                       "threats) if the host app provided it.",
        "parameters": {"type": "object", "properties": {}},
    },
})
def _system_telemetry(args: dict) -> Any:
    if _telemetry_provider is None:
        return {"error": "no live telemetry provided by host"}
    try:
        return _telemetry_provider() or {"note": "no telemetry available"}
    except Exception as e:
        return {"error": str(e)}


# ── Public API ─────────────────────────────────────────────────────────────────

def schemas() -> list[dict]:
    """Tool schemas to hand to the model (OpenAI function-calling format)."""
    return [schema for schema, _ in _REGISTRY.values()]


def execute(name: str, args: dict) -> Any:
    entry = _REGISTRY.get(name)
    if entry is None:
        return {"error": f"unknown tool '{name}'"}
    return entry[1](args or {})
