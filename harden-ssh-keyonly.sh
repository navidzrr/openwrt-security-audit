#!/usr/bin/env bash
# Disables SSH password auth on a standard Linux host (OpenSSH), the safe
# way: validate before restart, keep the current session open as a fallback,
# verify from a second connection before trusting it.
#
# This does NOT edit /etc/ssh/sshd_config. On many cloud images that file is
# overridden by drop-ins in sshd_config.d/ that are read FIRST — OpenSSH
# takes the first match per keyword, not the last. Cloud-init and some
# providers ship a drop-in that re-enables password auth on every boot;
# editing sshd_config directly can have zero effect and you won't find out
# until the next reboot silently undoes it.
#
# The fix is a drop-in named to sort before all of them.
set -euo pipefail

DROPIN=/etc/ssh/sshd_config.d/00-aaa-keyonly.conf

echo "Existing drop-ins (read in this order, first match per keyword wins):"
ls /etc/ssh/sshd_config.d/ 2>/dev/null | sort || echo "  (none)"
echo

cat > "$DROPIN" <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
EOF
# KbdInteractiveAuthentication matters even with PasswordAuthentication no:
# with UsePAM yes, PAM can still offer a password prompt through
# keyboard-interactive. PermitRootLogin prohibit-password (not "no") keeps
# root key login working while blocking root passwords specifically.

echo "Wrote $DROPIN"
echo

sshd -t
echo "Config validates."

echo
echo "Effective values sshd will actually use:"
sshd -T | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin) '
echo
echo "The three lines above MUST say 'no' / 'no' / 'prohibit-password'."
echo "If any say something else, another file in sshd_config.d/ sorts ahead"
echo "of 00-aaa-keyonly.conf alphabetically — rename this one earlier."
echo
read -rp "Restart sshd now? Keep this session open and test from a SECOND terminal before closing it. [y/N] " ans
if [ "$ans" = y ] || [ "$ans" = Y ]; then
    systemctl restart ssh 2>/dev/null || systemctl restart sshd
    echo "Restarted. From a second terminal, confirm BOTH of these before closing this session:"
    echo "  ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no user@host   # must be refused"
    echo "  ssh -i your_key -o PasswordAuthentication=no user@host 'echo key auth ok'        # must succeed"
else
    echo "Not restarted. Run 'systemctl restart ssh' when ready."
fi
