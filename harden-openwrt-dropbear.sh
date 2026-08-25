#!/usr/bin/env bash
# Disables password login on OpenWrt's dropbear SSH server, key-only,
# with the verification steps that prevent locking yourself out of a
# router you may not have physical access to.
#
# Usage: harden-openwrt-dropbear.sh "<your public key>"
set -euo pipefail

PUBKEY="${1:?usage: harden-openwrt-dropbear.sh \"<ssh public key>\"}"

echo "Step 1: install the public key (while password auth still works)."
mkdir -p /etc/dropbear
grep -qF "$PUBKEY" /etc/dropbear/authorized_keys 2>/dev/null || \
    echo "$PUBKEY" >> /etc/dropbear/authorized_keys
chmod 600 /etc/dropbear/authorized_keys
echo "  done."
echo

echo "Step 2: DO NOT PROCEED until you've confirmed, from a NEW terminal,"
echo "that key auth works:"
echo "  ssh -i /path/to/your/key root@<router-ip>"
echo
read -rp "Did that just succeed with no password prompt? [y/N] " ans
if [ "$ans" != y ] && [ "$ans" != Y ]; then
    echo "Stopping here. Fix key auth first — nothing below has run."
    exit 1
fi

echo
echo "Step 3: disabling password auth."
uci set dropbear.@dropbear[0].PasswordAuth='off'
uci set dropbear.@dropbear[0].RootPasswordAuth='off'
uci commit dropbear
service dropbear restart
echo "  dropbear restarted with password auth off."
echo

echo "Step 4: verify from a NEW connection (your current session, if you have"
echo "one open, is unaffected and stays your fallback):"
echo "  ssh -i /path/to/your/key root@<router-ip> 'echo key auth ok'   # must succeed"
echo "  ssh -o PreferredAuthentications=password root@<router-ip>       # must be refused"
echo
echo "If the router's Wi-Fi password is also the root/admin password, that"
echo "reuse is a separate problem this script doesn't touch — anyone with"
echo "the Wi-Fi password can still reach LuCI over the LAN. Change one of"
echo "them so they differ."
