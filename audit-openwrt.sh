#!/usr/bin/env bash
# Read-only security audit for an OpenWrt router. Makes zero changes —
# every command here is a read (uci get/show, cat, iptables/nft -L, ss).
# Run it over SSH: ssh root@<router> 'bash -s' < audit-openwrt.sh
#
# Findings are grouped by severity. A finding here means "worth a human
# decision", not "definitely wrong for your setup" — e.g. rp_filter=0 is
# sometimes a deliberate choice for policy routing.
set -u

say()  { printf '%s\n' "$*"; }
hdr()  { printf '\n## %s\n' "$*"; }
crit() { printf '  [CRITICAL] %s\n' "$*"; }
high() { printf '  [HIGH] %s\n' "$*"; }
med()  { printf '  [MEDIUM] %s\n' "$*"; }
low()  { printf '  [LOW] %s\n' "$*"; }
ok()   { printf '  [OK] %s\n' "$*"; }

say "OpenWrt security audit — $(date -u +%FT%TZ)"
say "Host: $(cat /etc/openwrt_release 2>/dev/null | grep DISTRIB_DESCRIPTION | cut -d\' -f2)"
say "Kernel: $(uname -r)"

hdr "SSH / dropbear"
DROPBEAR_PW=$(uci get dropbear.@dropbear[0].PasswordAuth 2>/dev/null || echo "on (default)")
DROPBEAR_ROOT_PW=$(uci get dropbear.@dropbear[0].RootPasswordAuth 2>/dev/null || echo "on (default)")
if [ "$DROPBEAR_PW" != "off" ] || [ "$DROPBEAR_ROOT_PW" != "off" ]; then
    if [ ! -s /etc/dropbear/authorized_keys ]; then
        crit "Password auth is enabled and no authorized_keys exist — password is the only way in."
    else
        high "Password auth is enabled alongside key auth. Disable it once keys are confirmed working."
    fi
else
    ok "Password auth disabled; key-only login."
fi

hdr "WAN-facing firewall rules"
WAN_SSH=$(uci show firewall 2>/dev/null | grep -B2 "dest_port='22'" | grep -c "src='wan'")
if [ "${WAN_SSH:-0}" -gt 0 ]; then
    high "SSH (port 22) is reachable from the WAN zone. Prefer reaching the router over an existing VPN/tunnel instead."
else
    ok "No WAN-zone rule opens port 22."
fi

LUCI_HTTP=$(uci get uhttpd.main.listen_http 2>/dev/null)
LUCI_REDIRECT=$(uci get uhttpd.main.redirect_https 2>/dev/null)
if [ -n "$LUCI_HTTP" ] && [ "$LUCI_REDIRECT" != "1" ]; then
    med "LuCI web UI is served over plaintext HTTP ($LUCI_HTTP) with no HTTPS redirect."
fi

hdr "Credential reuse"
ROOT_HASH=$(grep '^root:' /etc/shadow 2>/dev/null | cut -d: -f2)
WIFI_KEYS=$(uci show wireless 2>/dev/null | grep -oE "key='[^']*'" | cut -d\' -f2 | sort -u)
# This can only compare hash vs plaintext if you paste a known Wi-Fi key in
# manually — automated hash-vs-plaintext comparison isn't meaningful here.
# Left as a manual check with the data surfaced:
if [ -n "$WIFI_KEYS" ]; then
    med "Wi-Fi PSKs configured: $(echo "$WIFI_KEYS" | wc -l) network(s). Manually confirm none of these equal the root/admin password."
fi

hdr "VPN zone permissiveness"
uci show firewall 2>/dev/null | grep -A5 "name='wg'" | grep -q "input='ACCEPT'" && \
    high "The WireGuard firewall zone accepts all input traffic — any peer key grants full router admin (SSH, LuCI, DNS), not just LAN forwarding. Scope this to needed ports."

hdr "Unmanaged / unsigned software"
low "Full unmanaged-binary sweep is slow over SSH (opkg/apk 'who-owns' per file); recommend spot-checking any process in 'ps' you don't recognize with: opkg list-installed | grep <name>, or apk info --who-owns <path> on newer OpenWrt."

hdr "Third-party package feeds"
FEED_COUNT=$(grep -c '^' /etc/opkg/customfeeds.conf 2>/dev/null || echo 0)
if [ "$FEED_COUNT" -gt 0 ]; then
    med "Custom package feeds are configured ($FEED_COUNT). Confirm each has a matching signing key in /etc/opkg/keys or /etc/apk/keys — an unmatched feed means packages installed with signature checking bypassed."
fi

hdr "Kernel network hardening"
[ "$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null)" = "1" ] && ok "tcp_syncookies enabled" || med "tcp_syncookies disabled"
[ "$(sysctl -n net.ipv4.conf.all.accept_redirects 2>/dev/null)" = "0" ] && ok "ICMP redirects rejected" || med "accept_redirects enabled"
RPF=$(sysctl -n net.ipv4.conf.all.rp_filter 2>/dev/null)
[ "$RPF" = "0" ] && low "rp_filter=0 (reverse-path filtering off) — fine if deliberate for policy routing, otherwise permits source-address spoofing."

hdr "Wireless management-frame protection"
uci show wireless 2>/dev/null | grep -q "ieee80211w='2'" || \
    med "802.11w (management frame protection) is not set to required (2) on at least one radio — deauth attacks remain possible against clients that don't opt in."

hdr "Network segmentation"
GUEST=$(uci show wireless 2>/dev/null | grep -c "ssid=.*[Gg]uest")
[ "$GUEST" -eq 0 ] && low "No guest SSID found — all Wi-Fi clients share one broadcast domain with the router."

hdr "Logging"
LOG_SIZE=$(uci get system.@system[0].log_size 2>/dev/null || echo 16)
[ "$LOG_SIZE" -lt 256 ] && low "In-memory log ring is ${LOG_SIZE}KB — likely covers only a few hours. Consider log_size increase or remote syslog if you need to investigate after the fact."

hdr "Firmware currency"
say "  Build date: $(grep DISTRIB_RELEASE /etc/openwrt_release 2>/dev/null)"
low "Compare against the latest stable at openwrt.org/releases — this script can't check reachability to the update server."

say ""
say "Audit complete. Nothing was changed."
