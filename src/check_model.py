#!/usr/bin/env python3
"""Check that a model can do tool/function calling with CyberGuard's tools.

  python3 src/check_model.py                       # test the providers in models.json
  python3 src/check_model.py --model hermes3:latest  # test one Ollama model quickly
  python3 src/check_model.py --model NAME --base-url http://localhost:1234/v1

Exit code 0 = every tested model called a tool and answered; 1 = at least one didn't.
Works for any model, censored or not — it only checks tool-calling behaviour."""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import ai_tools
import providers

PROMPT = "Look up CVE-2021-44228 with your tool and summarize it in one sentence."


def check(p: providers.Provider) -> bool:
    chain = providers.ProviderChain([p])
    msgs = [{"role": "system", "content": providers.load_persona()},
            {"role": "user", "content": PROMPT}]
    r = chain.chat(msgs, tools=ai_tools.schemas(), tool_executor=ai_tools.execute)
    called = [c["name"] for c in r.get("tool_calls", [])]
    ok = bool(called) and bool((r.get("reply") or "").strip())
    status = "PASS" if ok else "FAIL"
    detail = f"tools called: {called or 'none'}"
    if r.get("errors"):
        detail += f" | errors: {r['errors']}"
    elif not called:
        detail += " | model answered without calling a tool (weak function calling, or set supports_tools correctly)"
    print(f"[{status}] {p.name} ({p.model}) — {detail}")
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", help="test this model name instead of models.json")
    ap.add_argument("--base-url", default="http://localhost:11434/v1",
                    help="OpenAI-compatible endpoint (default: local Ollama)")
    ap.add_argument("--api-key", default="ollama")
    a = ap.parse_args()
    if a.model:
        chain = [providers.Provider(name="check", kind="openai", base_url=a.base_url,
                                    api_key=a.api_key, model=a.model, supports_tools=True)]
    else:
        chain = providers.load_providers()
    if not chain:
        print("No providers configured. Create src/models.json (see src/models.example.json).")
        return 1
    results = [check(p) for p in chain]
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
