"""Tests for src/providers.py and src/ai_tools.py.
Run: python3 tests/test_providers.py
No network, no model, no backend packages required — the one model call is mocked."""
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import providers
import ai_tools

# ── Config loading ────────────────────────────────────────────────────────────

# Legacy env fallback: produces a magnitude + ollama chain with no config file.
for v in ("CYBERGUARD_MODELS_FILE",):
    os.environ.pop(v, None)
# Hermetic: ignore any real src/models.json on the machine running the tests.
_real_here = providers._HERE
providers._HERE = Path(tempfile.mkdtemp())
legacy = providers.load_providers()
assert [p.name for p in legacy] == ["magnitude", "ollama"], [p.name for p in legacy]
assert all(p.kind == "openai" for p in legacy)
providers._HERE = _real_here

# File config: respected, keys resolved from env, inline keys never required.
os.environ["MY_KEY"] = "secret-123"
cfg = {"providers": [
    {"name": "a", "kind": "openai", "base_url": "http://x/v1", "model": "m1", "api_key_env": "MY_KEY"},
    {"name": "b", "kind": "ollama", "base_url": "http://y", "model": "m2"},
    {"name": "bad-no-model", "kind": "openai"},  # dropped
]}
f = Path(tempfile.mkdtemp()) / "models.json"
f.write_text(json.dumps(cfg))
os.environ["CYBERGUARD_MODELS_FILE"] = str(f)
loaded = providers.load_providers()
assert [p.name for p in loaded] == ["a", "b"], [p.name for p in loaded]
assert loaded[0].api_key == "secret-123"
# public() must never leak the key
assert "api_key" not in loaded[0].public() and loaded[0].public()["has_key"] is True

# ── Persona override ────────────────────────────────────────────────────────────

os.environ.pop("CYBERGUARD_PERSONA", None)
os.environ.pop("CYBERGUARD_PERSONA_FILE", None)
assert "security" in providers.load_persona().lower()
os.environ["CYBERGUARD_PERSONA"] = "CUSTOM VOICE"
assert providers.load_persona() == "CUSTOM VOICE"
os.environ.pop("CYBERGUARD_PERSONA")

# ── Tool registry ───────────────────────────────────────────────────────────────

names = {s["function"]["name"] for s in ai_tools.schemas()}
assert {"cve_lookup", "threat_pack_info", "system_telemetry"} <= names, names
assert ai_tools.execute("does_not_exist", {})["error"].startswith("unknown tool")

# telemetry tool reflects the host-provided snapshot
ai_tools.set_telemetry_provider(lambda: {"telemetry": "cpu 9%"})
assert ai_tools.execute("system_telemetry", {}) == {"telemetry": "cpu 9%"}

# ── Offline fallback is graceful (never raises) ──────────────────────────────────

chain = providers.ProviderChain([
    providers.Provider(name="dead", kind="openai", model="m",
                       base_url="http://127.0.0.1:1/v1", api_key="k")
])
out = chain.chat([{"role": "user", "content": "hi"}])
assert out["model"] is None and out["backend"] == "none"
assert "No model backend available" in out["reply"]

# ── Tool-calling loop (mocked OpenAI client) ─────────────────────────────────────

class _Fn:
    def __init__(self, name, args): self.name, self.arguments = name, args
class _TC:
    def __init__(self, i, n, a): self.id, self.type, self.function = i, "function", _Fn(n, a)
class _Msg:
    def __init__(self, content=None, tool_calls=None): self.content, self.tool_calls = content, tool_calls
class _Resp:
    def __init__(self, msg): self.choices = [type("C", (), {"message": msg})()]
class _Completions:
    def __init__(self): self.n = 0
    def create(self, **kw):
        self.n += 1
        if self.n == 1:
            return _Resp(_Msg(content="", tool_calls=[_TC("c1", "threat_pack_info", "{}")]))
        assert any(m.get("role") == "tool" for m in kw["messages"]), "tool result not fed back"
        return _Resp(_Msg(content="final answer"))
class _Client:
    def __init__(self): self.chat = type("Ch", (), {"completions": _Completions()})()

providers._openai_client = lambda p: _Client()
p = providers.Provider(name="mock", kind="openai", model="m", base_url="x", api_key="k")
res = providers.ProviderChain([p]).chat(
    [{"role": "user", "content": "what can you detect?"}],
    tools=ai_tools.schemas(), tool_executor=ai_tools.execute)
assert res["reply"] == "final answer", res
assert res["tool_calls"] and res["tool_calls"][0]["name"] == "threat_pack_info"
assert res["provider"] == "mock" and res["backend"] == "openai"

print("test_providers: all passed")
