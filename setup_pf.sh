#!/bin/bash
# setup_pf.sh — one-time macOS setup for CyberGuard honeypot auto-blocking (pf).
#
#   sudo bash setup_pf.sh            install
#   sudo bash setup_pf.sh uninstall  remove the helper, sudoers rule and pf rule
#
# Then set CYBERGUARD_AUTOBLOCK=1 in .env. Auto-blocking stays off until you do.
#
# What it installs:
#   • /usr/local/libexec/cyberguard-pf — root-owned helper, the only thing CyberGuard
#     may run as root. It accepts exactly: add|delete <public IPv4[/16-32]> or show,
#     and refuses loopback, private, link-local, CGNAT and multicast ranges.
#   • /etc/sudoers.d/cyberguard — lets your user run that helper without a password.
#   • A pf table + block rule appended to the END of /etc/pf.conf (after Apple's
#     anchors, as pf requires). The original is backed up to /etc/pf.conf.cyberguard.bak.

set -euo pipefail

PF_TABLE="cyberguard_block"
BLOCKLIST="/etc/cyberguard_blocklist"
PF_CONF="/etc/pf.conf"
HELPER="/usr/local/libexec/cyberguard-pf"
SUDOERS_FILE="/etc/sudoers.d/cyberguard"
MARK="# CyberGuard AI"

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo."; exit 1; }
[ "$(uname)" = "Darwin" ] || { echo "macOS only (pf)."; exit 1; }
USER_NAME="${SUDO_USER:-}"
[ -n "$USER_NAME" ] && [ "$USER_NAME" != "root" ] || { echo "Run via sudo from your normal account."; exit 1; }

if [ "${1:-}" = "uninstall" ]; then
  rm -f "$HELPER" "$SUDOERS_FILE"
  if grep -q "$MARK" "$PF_CONF"; then
    cp "$PF_CONF" "$PF_CONF.cyberguard.bak"
    grep -v -e "$MARK" -e "<$PF_TABLE>" "$PF_CONF.cyberguard.bak" > "$PF_CONF"
    pfctl -f "$PF_CONF"
  fi
  pfctl -t "$PF_TABLE" -T kill 2>/dev/null || true
  echo "Removed. $BLOCKLIST was kept; delete it yourself if you no longer want it."
  exit 0
fi

echo "=== CyberGuard AI — pf auto-block setup for $USER_NAME ==="

# 1. Persistent block file pf loads at boot
touch "$BLOCKLIST"; chown root:wheel "$BLOCKLIST"; chmod 644 "$BLOCKLIST"

# 2. Helper (validates every argument before touching pf)
mkdir -p "$(dirname "$HELPER")"
cat > "$HELPER" <<'HELPER_EOF'
#!/bin/bash
# cyberguard-pf — installed by CyberGuard setup_pf.sh. Runs as root via sudo.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
TABLE="cyberguard_block"
FILE="/etc/cyberguard_blocklist"

die() { echo "cyberguard-pf: $*" >&2; exit 2; }

valid_public() {
  local o1 o2 o3 o4 bits
  [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(/([0-9]{1,2}))?$ ]] || return 1
  o1=$((10#${BASH_REMATCH[1]})); o2=$((10#${BASH_REMATCH[2]}))
  o3=$((10#${BASH_REMATCH[3]})); o4=$((10#${BASH_REMATCH[4]}))
  bits=$((10#${BASH_REMATCH[6]:-32}))
  for o in $o1 $o2 $o3 $o4; do [ "$o" -le 255 ] || return 1; done
  [ "$bits" -ge 16 ] && [ "$bits" -le 32 ] || return 1          # never wider than a /16
  [ "$o1" -eq 0 ] || [ "$o1" -eq 10 ] || [ "$o1" -eq 127 ] || [ "$o1" -ge 224 ] && return 1
  [ "$o1" -eq 169 ] && [ "$o2" -eq 254 ] && return 1
  [ "$o1" -eq 172 ] && [ "$o2" -ge 16 ] && [ "$o2" -le 31 ] && return 1
  [ "$o1" -eq 192 ] && [ "$o2" -eq 168 ] && return 1
  [ "$o1" -eq 100 ] && [ "$o2" -ge 64 ] && [ "$o2" -le 127 ] && return 1
  return 0
}

case "${1:-}:$#" in
  show:1)
    exec pfctl -q -t "$TABLE" -T show ;;
  add:2)
    valid_public "$2" || die "refusing to block '$2' (not a public IPv4 address/range)"
    pfctl -q -t "$TABLE" -T add "$2"
    grep -qxF "$2" "$FILE" || echo "$2" >> "$FILE" ;;
  delete:2)
    [[ "$2" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ ]] || die "bad address"
    pfctl -q -t "$TABLE" -T delete "$2" || true
    tmp=$(mktemp); grep -vxF "$2" "$FILE" > "$tmp" || true
    cat "$tmp" > "$FILE"; rm -f "$tmp" ;;
  *)
    die "usage: cyberguard-pf add|delete <ip[/cidr]> | show" ;;
esac
HELPER_EOF
chown root:wheel "$HELPER"; chmod 755 "$HELPER"
echo "Installed $HELPER"

# 3. pf table + rule, appended after Apple's anchors
if ! grep -q "<$PF_TABLE>" "$PF_CONF"; then
  cp "$PF_CONF" "$PF_CONF.cyberguard.bak"
  {
    echo ""
    echo "$MARK — auto-block table (setup_pf.sh)"
    echo "table <$PF_TABLE> persist file \"$BLOCKLIST\""
    echo "block drop in quick from <$PF_TABLE> to any $MARK"
  } >> "$PF_CONF"
  if ! pfctl -nf "$PF_CONF"; then
    cp "$PF_CONF.cyberguard.bak" "$PF_CONF"
    echo "pf rejected the new config — restored the original."; exit 1
  fi
  echo "Added pf table + block rule (backup: $PF_CONF.cyberguard.bak)"
else
  echo "pf table already present in $PF_CONF"
fi
pfctl -f "$PF_CONF"
pfctl -e 2>/dev/null || true
echo "pf loaded and enabled"

# 4. Passwordless sudo for the helper only (it validates its own arguments)
TMP_SUDO=$(mktemp)
echo "$USER_NAME ALL=(root) NOPASSWD: $HELPER" > "$TMP_SUDO"
if visudo -cf "$TMP_SUDO" >/dev/null; then
  install -m 440 -o root -g wheel "$TMP_SUDO" "$SUDOERS_FILE"
  echo "Sudoers rule written to $SUDOERS_FILE"
else
  rm -f "$TMP_SUDO"; echo "sudoers check failed — not installed"; exit 1
fi
rm -f "$TMP_SUDO"

echo
echo "=== Done. Set CYBERGUARD_AUTOBLOCK=1 in .env to turn auto-blocking on. ==="
echo "Show blocked:   sudo $HELPER show"
echo "Unblock an IP:  sudo $HELPER delete <IP>   (or use the IDS/IPS panel)"
