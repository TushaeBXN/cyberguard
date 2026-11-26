"""Print CodeQL SARIF findings as GitHub annotations + a job summary.

Fails the job when any finding is at SARIF level "error" (CodeQL's high/critical).
"""
import json, os, sys
from pathlib import Path

results = []
for f in Path(sys.argv[1]).glob("*.sarif"):
    run_data = json.loads(f.read_text())
    for run in run_data.get("runs", []):
        rules = {r["id"]: r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for r in run.get("results", []):
            loc = (r.get("locations") or [{}])[0].get("physicalLocation", {})
            path = loc.get("artifactLocation", {}).get("uri", "?")
            line = loc.get("region", {}).get("startLine", 1)
            rule = rules.get(r.get("ruleId"), {})
            level = r.get("level") or rule.get("defaultConfiguration", {}).get("level", "warning")
            results.append((level, r.get("ruleId"), path, line, r.get("message", {}).get("text", "").splitlines()[0]))

for level, rule, path, line, msg in results:
    kind = "error" if level == "error" else "warning"
    print(f"::{kind} file={path},line={line},title={rule}::{msg}")

summary = os.environ.get("GITHUB_STEP_SUMMARY")
if summary:
    with open(summary, "a") as out:
        out.write(f"### CodeQL: {len(results)} finding(s)\n\n")
        for level, rule, path, line, msg in results:
            out.write(f"- **{level}** `{rule}` {path}:{line} — {msg}\n")

errors = [r for r in results if r[0] == "error"]
print(f"{len(results)} finding(s), {len(errors)} at error level")
sys.exit(1 if errors else 0)
