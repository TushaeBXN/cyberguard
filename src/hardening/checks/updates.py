"""Pending OS and package updates."""
import os
import shutil

from ._shell import OS, run, finding

BREW_PATHS = ("/opt/homebrew/bin/brew", "/usr/local/bin/brew")


def _brew() -> str:
    # Electron starts us with a minimal PATH, so look in Homebrew's usual places too.
    return shutil.which("brew") or next((p for p in BREW_PATHS if os.path.exists(p)), "")


def parse_softwareupdate(output: str):
    """Return the update labels, [] if up to date, or None if the output is unrecognised."""
    if "No new software available" in output:
        return []
    labels = [l.split("Label:", 1)[1].strip() for l in output.splitlines() if "Label:" in l]
    return labels or None


async def scan() -> list:
    findings = []
    if OS == "darwin":
        labels = parse_softwareupdate(await run("softwareupdate -l 2>&1", timeout=120))
        if labels is None:
            findings.append(finding("updates", "macos_updates_unknown", "low",
                                    "Could not tell whether macOS updates are pending"))
        elif labels:
            findings.append(finding("updates", "macos_updates_available", "high",
                                    f"{len(labels)} macOS update(s) waiting to install", updates=labels))
        else:
            findings.append(finding("updates", "macos_updates_current", "info", "macOS is up to date"))

        brew = _brew()
        if brew:
            outdated = [l for l in (await run(f"'{brew}' outdated --quiet", timeout=60)).splitlines() if l.strip()]
            if outdated:
                findings.append(finding("updates", "homebrew_outdated", "medium",
                                        f"{len(outdated)} Homebrew package(s) are out of date", packages=outdated[:50]))
    elif OS == "linux":
        count = None
        if shutil.which("apt-get"):
            out = await run("apt-get -s upgrade 2>/dev/null | grep -c '^Inst'", timeout=60)
            count = int(out.strip()) if out.strip().isdigit() else None
        elif shutil.which("dnf") or shutil.which("yum"):
            tool = "dnf" if shutil.which("dnf") else "yum"
            out = await run(f"{tool} -q check-update 2>/dev/null", timeout=120)
            count = len([l for l in out.splitlines() if l.strip() and not l.startswith(" ")])
        if count is None:
            findings.append(finding("updates", "linux_updates_unknown", "low",
                                    "Could not tell whether package updates are pending"))
        elif count:
            findings.append(finding("updates", "linux_updates_available", "high",
                                    f"{count} package update(s) available"))
        else:
            findings.append(finding("updates", "linux_updates_current", "info", "Packages are up to date"))
    else:
        findings.append(finding("updates", "updates_unsupported", "info", f"Update check not supported on {OS}"))
    return findings
