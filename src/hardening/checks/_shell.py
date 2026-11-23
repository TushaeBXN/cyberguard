"""Shared helpers for the hardening checks.

Checks only read system state. They never call sudo: inside the desktop app
there is no terminal to type a password into, so a sudo prompt would hang the
scan. Anything that needs root to read is reported as "could not check".
"""
import asyncio
import platform

OS = platform.system().lower()  # "darwin" | "linux" | "windows"


async def run(cmd: str, timeout: float = 15) -> str:
    """Run a fixed shell command and return its stdout ('' on error or timeout)."""
    try:
        proc = await asyncio.create_subprocess_shell(
            cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            stdin=asyncio.subprocess.DEVNULL,
        )
    except OSError:
        return ""
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return ""
    return out.decode(errors="replace")


def finding(module: str, check: str, severity: str, description: str, **extra) -> dict:
    """A finding: module + check name identify it; severity is critical|high|medium|low|info."""
    return {"module": module, "check": check, "severity": severity,
            "description": description, "platform": OS, **extra}
