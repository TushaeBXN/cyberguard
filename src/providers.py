"""
providers.py — model-agnostic inference layer for CyberGuard AI.

CyberGuard does not care what model answers. Point it at any backend that can
hold a security conversation and call tools, and it works:

  • Any OpenAI-compatible server — Ollama (/v1), LM Studio, vLLM, llama.cpp
    server, text-generation-webui, LocalAI, Magnitude, or a hosted gateway
    (OpenRouter, Together, Groq, DeepInfra, Fireworks, ...). This is the
    universal path; most "uncensored"/abliterated local models are served this
    way, so they plug straight in.
  • Native Ollama (the `ollama` python client).
  • Anthropic (the `anthropic` python client).

Configuration (first match wins):
  1. $CYBERGUARD_MODELS_FILE — path to a JSON file (see models.example.json)
  2. src/models.json — if present next to this file
  3. Legacy environment variables (MAGNITUDE_BASE / KERRIGAN_MODEL + Ollama),
     so existing setups keep working with no config file.

Each provider in the list is tried in order; the first that answers wins, the
rest are fallbacks. A provider that is not installed or not reachable is
skipped, never fatal.

This module is intentionally dependency-light: the `openai` / `ollama` /
`anthropic` packages are imported lazily and only if a provider uses them.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

_HERE = Path(__file__).resolve().parent

# How many tool-call rounds we allow before giving up (prevents infinite loops
# where a model keeps calling tools without ever answering).
MAX_TOOL_ROUNDS = int(os.environ.get("CYBERGUARD_MAX_TOOL_ROUNDS", "6"))


@dataclass
class Provider:
    """One configured inference backend."""
    name: str
    kind: str                      # "openai" | "ollama" | "anthropic"
    model: str
    base_url: Optional[str] = None
    api_key: Optional[str] = None  # resolved value (never logged)
    temperature: float = 0.6
    top_p: float = 0.95
    max_tokens: int = 2048
    supports_tools: bool = True
    extra: dict[str, Any] = field(default_factory=dict)

    def public(self) -> dict[str, Any]:
        """Config-safe view for /status and /models — never exposes the key."""
        return {
            "name": self.name,
            "kind": self.kind,
            "model": self.model,
            "base_url": self.base_url,
            "supports_tools": self.supports_tools,
            "has_key": bool(self.api_key),
        }


# ── Config loading ────────────────────────────────────────────────────────────

def _resolve_key(entry: dict[str, Any]) -> Optional[str]:
    """A provider may carry an inline `api_key`, or name an env var to read it
    from via `api_key_env`. Inline keys are discouraged (keep them out of the
    repo) but allowed for throwaway local setups."""
    if entry.get("api_key"):
        return str(entry["api_key"])
    env = entry.get("api_key_env")
    if env:
        return os.environ.get(env)
    return None


def _provider_from_entry(entry: dict[str, Any]) -> Optional[Provider]:
    kind = (entry.get("kind") or "openai").lower()
    model = entry.get("model")
    if not model:
        return None
    key = _resolve_key(entry)
    # OpenAI-compatible servers almost always require *some* non-empty key even
    # when they ignore it (Ollama, LM Studio, vLLM). Default to a dummy so the
    # client library does not refuse to start.
    if kind == "openai" and not key:
        key = entry.get("api_key") or "not-needed"
    return Provider(
        name=entry.get("name") or f"{kind}:{model}",
        kind=kind,
        model=model,
        base_url=entry.get("base_url"),
        api_key=key,
        temperature=float(entry.get("temperature", 0.6)),
        top_p=float(entry.get("top_p", 0.95)),
        max_tokens=int(entry.get("max_tokens", 2048)),
        supports_tools=bool(entry.get("supports_tools", True)),
        extra=entry.get("extra", {}) or {},
    )


def _load_from_file(path: Path) -> list[Provider]:
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = data.get("providers", data) if isinstance(data, dict) else data
    out: list[Provider] = []
    for e in entries or []:
        p = _provider_from_entry(e)
        if p:
            out.append(p)
    return out


def _legacy_env_providers() -> list[Provider]:
    """Reconstruct the old Magnitude→Ollama chain from environment variables so
    existing installs keep working with zero config."""
    providers: list[Provider] = []

    mag_base = os.environ.get("MAGNITUDE_BASE", "http://localhost:10240/v1")
    mag_model = os.environ.get("KERRIGAN_MODEL", "kerrigan-fantasma-q4_k_m")
    providers.append(Provider(
        name="magnitude",
        kind="openai",
        model=mag_model,
        base_url=mag_base,
        api_key=os.environ.get("MAGNITUDE_KEY", "magnitude"),
        temperature=0.6,
    ))

    # Ollama fallback via its OpenAI-compatible endpoint (works with tools and
    # with any model the user has pulled).
    ollama_host = os.environ.get("OLLAMA_HOST", "http://localhost:11434").rstrip("/")
    providers.append(Provider(
        name="ollama",
        kind="openai",
        model=os.environ.get("OLLAMA_MODEL", "kerrigan"),
        base_url=f"{ollama_host}/v1",
        api_key="ollama",
        temperature=0.6,
    ))
    return providers


def load_providers() -> list[Provider]:
    env_file = os.environ.get("CYBERGUARD_MODELS_FILE")
    if env_file and Path(env_file).is_file():
        return _load_from_file(Path(env_file))
    local = _HERE / "models.json"
    if local.is_file():
        return _load_from_file(local)
    return _legacy_env_providers()


# ── Persona (also model-agnostic) ──────────────────────────────────────────────

_DEFAULT_PERSONA = (
    "You are a security research assistant running inside CyberGuard AI on this "
    "machine. Be direct and specific. No hedging, no filler. If you are certain, "
    "say it cleanly; if you are not, use a tool to check rather than guessing.\n\n"
    "You have DIRECT ACCESS to this machine's live security telemetry — it is "
    "injected below when available. Do not claim you lack real-time data when it "
    "is present; answer specifically about THIS machine.\n\n"
    "When a tool can get a more accurate or current answer (CVE status, detection "
    "rules, live telemetry), call it instead of relying on memory."
)


def load_persona() -> str:
    """Persona text, overridable so a plugged-in model is not forced into the
    Kerrigan voice. $CYBERGUARD_PERSONA (inline) or $CYBERGUARD_PERSONA_FILE."""
    inline = os.environ.get("CYBERGUARD_PERSONA")
    if inline:
        return inline
    pf = os.environ.get("CYBERGUARD_PERSONA_FILE")
    if pf and Path(pf).is_file():
        return Path(pf).read_text(encoding="utf-8")
    return _DEFAULT_PERSONA


# ── Backend calls ───────────────────────────────────────────────────────────────

class _Unavailable(Exception):
    """Backend library missing or client could not be constructed."""


def _openai_client(p: Provider):
    try:
        from openai import OpenAI
    except ImportError as e:
        raise _Unavailable(f"openai package not installed ({e})")
    return OpenAI(api_key=p.api_key or "not-needed", base_url=p.base_url)


def _call_openai(p: Provider, messages, tools, tool_executor) -> dict[str, Any]:
    client = _openai_client(p)
    use_tools = bool(tools) and p.supports_tools
    convo = list(messages)
    calls_made: list[dict[str, Any]] = []

    for _ in range(MAX_TOOL_ROUNDS if use_tools else 1):
        kwargs: dict[str, Any] = dict(
            model=p.model, messages=convo,
            temperature=p.temperature, top_p=p.top_p, max_tokens=p.max_tokens,
        )
        if use_tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = "auto"
        kwargs.update(p.extra.get("completion_kwargs", {}))

        resp = client.chat.completions.create(**kwargs)
        msg = resp.choices[0].message
        tool_calls = getattr(msg, "tool_calls", None)

        if not use_tools or not tool_calls:
            return {"reply": msg.content or "", "model": p.model, "tool_calls": calls_made}

        # Record the assistant turn that requested the tools, then run them.
        convo.append({
            "role": "assistant",
            "content": msg.content or "",
            "tool_calls": [
                {"id": tc.id, "type": "function",
                 "function": {"name": tc.function.name, "arguments": tc.function.arguments}}
                for tc in tool_calls
            ],
        })
        for tc in tool_calls:
            name = tc.function.name
            try:
                args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                args = {}
            result = _run_tool(tool_executor, name, args)
            calls_made.append({"name": name, "args": args})
            convo.append({"role": "tool", "tool_call_id": tc.id,
                          "content": json.dumps(result)[:8000]})

    # Ran out of rounds — ask once more without tools so the model must answer.
    resp = client.chat.completions.create(
        model=p.model, messages=convo,
        temperature=p.temperature, max_tokens=p.max_tokens)
    return {"reply": resp.choices[0].message.content or "", "model": p.model, "tool_calls": calls_made}


def _call_ollama(p: Provider, messages, tools, tool_executor) -> dict[str, Any]:
    try:
        import ollama
    except ImportError as e:
        raise _Unavailable(f"ollama package not installed ({e})")
    client = ollama.Client(host=p.base_url) if p.base_url else ollama
    use_tools = bool(tools) and p.supports_tools
    convo = list(messages)
    calls_made: list[dict[str, Any]] = []

    for _ in range(MAX_TOOL_ROUNDS if use_tools else 1):
        kwargs: dict[str, Any] = {"model": p.model, "messages": convo,
                                  "options": {"temperature": p.temperature}}
        if use_tools:
            kwargs["tools"] = tools
        resp = client.chat(**kwargs)
        msg = resp["message"]
        tool_calls = msg.get("tool_calls") if isinstance(msg, dict) else getattr(msg, "tool_calls", None)

        if not use_tools or not tool_calls:
            content = msg.get("content") if isinstance(msg, dict) else msg.content
            return {"reply": content or "", "model": p.model, "tool_calls": calls_made}

        convo.append({"role": "assistant", "content": msg.get("content", ""),
                      "tool_calls": tool_calls})
        for tc in tool_calls:
            fn = tc["function"] if isinstance(tc, dict) else tc.function
            name = fn["name"] if isinstance(fn, dict) else fn.name
            raw_args = fn.get("arguments", {}) if isinstance(fn, dict) else fn.arguments
            args = raw_args if isinstance(raw_args, dict) else json.loads(raw_args or "{}")
            result = _run_tool(tool_executor, name, args)
            calls_made.append({"name": name, "args": args})
            convo.append({"role": "tool", "content": json.dumps(result)[:8000]})

    resp = client.chat(model=p.model, messages=convo,
                       options={"temperature": p.temperature})
    return {"reply": resp["message"].get("content", "") if isinstance(resp["message"], dict)
            else resp["message"].content or "", "model": p.model, "tool_calls": calls_made}


def _call_anthropic(p: Provider, messages, tools, tool_executor) -> dict[str, Any]:
    try:
        from anthropic import Anthropic
    except ImportError as e:
        raise _Unavailable(f"anthropic package not installed ({e})")
    client = Anthropic(api_key=p.api_key, base_url=p.base_url) if p.base_url \
        else Anthropic(api_key=p.api_key)
    # Anthropic keeps the system prompt out of the messages array.
    system = "\n\n".join(m["content"] for m in messages if m.get("role") == "system")
    convo = [m for m in messages if m.get("role") != "system"]
    resp = client.messages.create(
        model=p.model, system=system or None, messages=convo,
        temperature=p.temperature, max_tokens=p.max_tokens)
    text = "".join(block.text for block in resp.content if getattr(block, "type", None) == "text")
    return {"reply": text, "model": p.model, "tool_calls": []}


_BACKENDS: dict[str, Callable] = {
    "openai": _call_openai,
    "ollama": _call_ollama,
    "anthropic": _call_anthropic,
}


def _run_tool(tool_executor, name: str, args: dict) -> Any:
    if not tool_executor:
        return {"error": f"tool '{name}' requested but no executor is configured"}
    try:
        return tool_executor(name, args)
    except Exception as e:  # a tool failing must not kill the conversation
        return {"error": f"tool '{name}' failed: {e}"}


# ── Public chain ────────────────────────────────────────────────────────────────

class ProviderChain:
    def __init__(self, providers: list[Provider]):
        self.providers = providers

    def describe(self) -> list[dict[str, Any]]:
        return [p.public() for p in self.providers]

    def chat(self, messages, tools=None, tool_executor=None) -> dict[str, Any]:
        """Try each provider in order; return the first success. The result
        dict always has: reply, model, provider, backend, tool_calls. On total
        failure it returns an offline message rather than raising."""
        errors: list[str] = []
        for p in self.providers:
            backend = _BACKENDS.get(p.kind)
            if backend is None:
                errors.append(f"{p.name}: unknown kind '{p.kind}'")
                continue
            try:
                out = backend(p, messages, tools, tool_executor)
                out["provider"] = p.name
                out["backend"] = p.kind
                if not out.get("model"):
                    out["model"] = p.model
                return out
            except _Unavailable as e:
                errors.append(f"{p.name}: {e}")
            except Exception as e:  # not running / model not loaded / network
                errors.append(f"{p.name}: {e}")
        return {
            "reply": ("[No model backend available. Configure one in "
                      "src/models.json or $CYBERGUARD_MODELS_FILE, or start a "
                      "local server (Ollama, LM Studio, vLLM). Tried: "
                      + "; ".join(errors) + "]"),
            "model": None, "provider": None, "backend": "none",
            "tool_calls": [], "errors": errors,
        }


_chain: Optional[ProviderChain] = None


def get_chain(reload: bool = False) -> ProviderChain:
    global _chain
    if _chain is None or reload:
        _chain = ProviderChain(load_providers())
    return _chain
