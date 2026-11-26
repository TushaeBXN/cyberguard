# CyberGuard detection pack

A data-driven detection layer. The engine (`engine.py`) is stdlib-only; the
adversary knowledge lives in `threats/*.json`. Adding a threat is adding a JSON
file — no Python changes. This is CyberGuard's own port of the discipline in the
upstream [ARTEX defense pack](https://github.com/jiwoochris/artex-global/tree/main/detections):
every indicator carries a `caveat`, because static strings are operator-configurable
and their **absence never means safety**.

## Two layers

- **Indicators** — a single string/UA/path/port. Cheap, brittle, higher false-positive
  risk. Good for a fast first pass.
- **Behaviors** — stateful (velocity, fan-out). Harder for an attacker to hide, because
  behavior is harder to change than a header.

Match a static string *and* a behavior before escalating.

## Running it standalone

```bash
python3 -m src.detections.engine      # runs the self-test on synthetic events
```

No FastAPI, Ollama, or database required.

## In the app

`kerrigan_server.py` loads the pack once at startup and runs every web-honeypot
hit through `pack.scan_http(event)`. Matches are logged as `honeypot_events` and
exposed over HTTP:

| Endpoint | Returns |
|---|---|
| `GET /detections/rules` | every loaded rule (threat, id, layer, severity, ATT&CK, caveat) |
| `GET /detections/threats` | one summary per adversary (summary, response playbook, references) |
| `GET /detections/matches?limit=N` | the most recent live matches |
| `POST /detections/scan` | match a single event you supply — `{ip,user_agent,path,method,payload,host}` |

## Threat file format (`threats/<id>.json`)

```jsonc
{
  "id": "artex",                 // unique slug, also the filename
  "name": "ARTEX autonomous pentester",
  "family": "autonomous-ai-pentest",
  "summary": "...",              // shown in the Threat Intel / IDS panel
  "attack": ["T1595", "T1046"],  // default ATT&CK ids for rules that omit their own
  "references": ["https://..."],

  "indicators": [                // atomic, stateless
    {
      "id": "enrich-user-agent",
      "title": "human-readable",
      "kind": "http.user-agent", // http.user-agent | http.path | http.method |
                                 // http.header | string |
                                 // host.file | host.port | host.table (host-triage only)
      "match": "prefix",         // exact | prefix | substring (default) | regex
      "value": "artex-enrich/",
      "severity": "high",        // low | medium | high | critical
      "attack": ["T1595.002"],   // optional; falls back to the threat's attack[]
      "source": "enrich/enrich.go",
      "caveat": "why a hit is a lead, not proof — REQUIRED"
    }
  ],

  "behaviors": [                 // stateful, sliding-window
    {
      "id": "enrich-scan-velocity",
      "kind": "velocity",        // velocity (N events/window from one ip) |
                                 // fanout   (N distinct values from one ip/window)
      "over": "http.path",       // fanout only: field breadth is measured over —
                                 //   host (default) | http.path | http.method | any event key
      "when": "artex-enrich/",   // optional gate: only count events whose
      "when_field": "http.user-agent",
      "when_match": "prefix",    //   when_field matches `when`.
                                 // Omit `when` entirely for a model-agnostic rule
                                 //   that fires without the attacker self-identifying.
      "window_s": 60,
      "threshold": 10,
      "severity": "high",
      "attack": ["T1595"],
      "caveat": "..."
    }
  ],

  "response": ["step 1", "step 2"]  // responder playbook, shown with a match
}
```

### `host.*` kinds

`host.file`, `host.port`, `host.table` are **host-triage leads**, not network
alerts. The engine never fires them from inbound traffic (`scan_http` skips them);
they are surfaced by `/detections/rules` so a responder standing at a suspect host
knows what to check with `ss`/`netstat`/`lsof` or a database inspection.

## Adding a threat

1. Copy `threats/artex.json` to `threats/<your-id>.json`.
2. Fill in indicators and behaviors, each with a real `source` and an honest `caveat`.
3. `python3 -m src.detections.engine` to confirm it loads and the self-test passes.

The engine skips a malformed JSON file with a warning rather than failing to start.
