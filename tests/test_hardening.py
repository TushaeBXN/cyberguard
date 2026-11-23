"""Tests for src/hardening. Run: python3 tests/test_hardening.py
Pure parsing/fix-table tests; nothing here touches the system or needs sudo."""
import os, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
os.environ["CYBERGUARD_DATA"] = tempfile.mkdtemp()
from hardening.checks.network import parse_listeners
from hardening.checks.accounts import effective_sshd_settings
from hardening.checks.updates import parse_softwareupdate
from hardening.fixes import fix_for
from hardening.agent import parse_explanations

# netstat (macOS) / ss (Linux) parsing: loopback vs exposed
mac = """tcp4  0 0  127.0.0.1.7432  *.*  LISTEN
tcp4  0 0  *.22  *.*  LISTEN
tcp6  0 0  ::1.6379  *.*  LISTEN
tcp4  0 0  192.168.1.5.5900  *.*  LISTEN
tcp4  0 0  10.0.0.2.51515  17.1.1.1.443  ESTABLISHED"""
assert parse_listeners(mac, "darwin") == {7432: False, 22: True, 6379: False, 5900: True}, parse_listeners(mac, "darwin")
lin = """LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*
LISTEN 0 128 0.0.0.0:22 0.0.0.0:*
LISTEN 0 511 [::]:80 [::]:*
LISTEN 0 70 [::1]:3306 [::]:*"""
assert parse_listeners(lin, "linux") == {53: False, 22: True, 80: True, 3306: False}, parse_listeners(lin, "linux")

# sshd: first value wins, Include expanded in place, Match blocks ignored, case-insensitive
d = Path(tempfile.mkdtemp()); (d / "sshd_config.d").mkdir()
(d / "sshd_config.d" / "100-x.conf").write_text("PasswordAuthentication yes\n")
(d / "sshd_config").write_text("Include sshd_config.d/*.conf\npasswordauthentication no\nPermitRootLogin yes # c\nMatch User bob\n  X11Forwarding yes\n")
s = effective_sshd_settings(d / "sshd_config")
assert s["passwordauthentication"] == ("yes", str(d / "sshd_config.d/100-x.conf")), s
assert s["permitrootlogin"][0] == "yes" and "x11forwarding" not in s, s

assert parse_softwareupdate("Software Update Tool\n\nNo new software available.\n") == []
assert parse_softwareupdate("* Label: macOS 26.1-25B78\n\tTitle: macOS\n* Label: Safari 26.1\n") == ["macOS 26.1-25B78", "Safari 26.1"]
assert parse_softwareupdate("") is None

# fixes: only fixed files accepted; sed works on BSD and GNU; nothing from the UI is trusted
f = fix_for({"check": "ssh_root_login", "severity": "critical", "file": "/etc/ssh/sshd_config"})
assert f["kind"] == "auto" and "[Pp][Ee][Rr]" in f["command"] and "sshd -t" in f["command"]
assert fix_for({"check": "ssh_root_login", "severity": "critical", "file": "/tmp/evil; rm -rf ~"})["kind"] == "manual"
assert fix_for({"check": "macos_firewall_on", "severity": "info"}) is None
assert fix_for({"check": "port_6379_exposed", "severity": "high", "port": 6379})["kind"] == "manual"

# the generated sed really rewrites the line (run against a temp copy, no sudo)
cfg = d / "copy.conf"; cfg.write_text("# PermitRootLogin yes\n  permitrootlogin yes\nPermitRootLoginX yes\n")
import re
cmd = f["command"].split(" && ")[0].replace("/etc/ssh/sshd_config", str(cfg))
assert os.system(cmd) == 0
assert cfg.read_text() == "# PermitRootLogin yes\n  PermitRootLogin no\nPermitRootLoginX yes\n", repr(cfg.read_text())
assert (d / "copy.conf.cyberguard.bak").exists()

# AI reply parsing tolerates fences / chatter, and can't inject fields
assert parse_explanations('Sure!\n```json\n[{"check":"a","explanation":"x","recommendation":"y","command":"rm"}]\n```') == {"a": {"explanation": "x", "recommendation": "y"}}
assert parse_explanations("no json here") == {}
print("unit tests OK")

