# openwrt-security-audit

A read-only security audit script for a home OpenWrt router, plus two
follow-up hardening scripts for the most common finding: password-based
SSH exposed to the internet.

```bash
ssh root@<router-ip> 'bash -s' < audit-openwrt.sh
```

Every check is a read — `uci get`/`show`, `cat`, `sysctl -n`, `ss`. Nothing
in `audit-openwrt.sh` writes, restarts a service, or changes firewall
state. That mattered in practice: the router this was first run against
had a family depending on it in real time, so "tell me what's wrong,
change nothing" was the actual requirement, not just a nice property.

## What it checks, and why these specifically

These aren't a generic checklist — they're the findings that actually
mattered on real routers, in order of how often each one turns out to be
the thing that matters:

- **SSH exposed to WAN with password auth, no rate limiting.** The
  single highest-value finding possible on a home router. If you already
  have a VPN or tunnel to the router, WAN-facing SSH usually buys you
  nothing you don't already have — it's pure attack surface.
- **Credential reuse between Wi-Fi PSK and the root/admin password.**
  This one chains with the finding above into a full remote takeover:
  anyone who has ever been given the Wi-Fi password can crack a WPA2
  handshake offline (PMKID capture is passive, no de-auth needed against
  modern APs) and use the recovered password for root SSH from anywhere,
  no proximity required after that.
- **VPN firewall zones with blanket `input=ACCEPT`.** Easy to set up this
  way and easy to forget about — it means any tunnel peer key grants full
  router admin (SSH, LuCI, DNS), not just LAN forwarding.
- **Unmanaged binaries running as root.** Something dropped into
  `/usr/bin` outside the package manager has no update path, no signature
  verification, and often no sandboxing — worth specifically checking
  whether it's `ujail`-confined the way stock daemons are.
- **Third-party feeds without a matching signing key.** A feed URL with
  no corresponding key in `/etc/opkg/keys` or `/etc/apk/keys` means
  packages from it were installed with signature checking silently
  bypassed.
- **Management-frame protection, log retention, guest network
  segmentation, firmware currency** — lower severity individually, still
  worth a line in the report.

## Two things this script deliberately does NOT try to detect

**Password-hash-equals-known-plaintext comparison.** The audit surfaces
*that* Wi-Fi PSKs and a root password hash both exist; it doesn't attempt
to crack or compare them automatically. That's a judgment call for a
human who knows both values, not something worth automating into a script
that might run somewhere it shouldn't.

**A full unmanaged-binary sweep.** Checking every file in `/usr/bin` and
`/usr/sbin` against the package database is slow over an SSH round trip
to a low-power router CPU, and mostly redundant with just looking at
`ps` output for anything unfamiliar. The script flags this as a manual
follow-up rather than pretending to do it exhaustively.

## Hardening scripts

Both follow the same discipline: **install the key, prove it works from a
separate connection, only then disable passwords** — in that order, never
reversed. The one way this goes wrong is removing the fallback before
confirming the replacement works, on a device you may only be able to
reach over the network you're currently modifying.

**`harden-ssh-keyonly.sh`** — for the router's upstream/adjacent Linux
hosts (a VPS, a Ubuntu box), not OpenWrt itself. It exists because of a
non-obvious OpenSSH behavior: cloud images frequently ship
`sshd_config.d/` drop-ins that re-enable password auth, and **OpenSSH
takes the first match per keyword across all included files, not the
last**. Editing `/etc/ssh/sshd_config` directly can have literally zero
effect if a drop-in ahead of it already set the same keyword — and
cloud-init can silently regenerate that drop-in on every boot, undoing a
manual edit at the next reboot with no error anywhere. The fix is a
drop-in deliberately named to sort first (`00-aaa-keyonly.conf`), which
keeps winning even if the provider's file reappears.

**`harden-openwrt-dropbear.sh`** — the OpenWrt-native equivalent via
`uci`/dropbear, for the router itself.

## Usage

```bash
# Read-only audit, safe to run any time:
ssh root@<router-ip> 'bash -s' < audit-openwrt.sh

# On an adjacent Linux host you administer over SSH:
scp harden-ssh-keyonly.sh host:/tmp/ && ssh host 'bash /tmp/harden-ssh-keyonly.sh'

# On the OpenWrt router itself:
scp harden-openwrt-dropbear.sh router:/tmp/
ssh router "bash /tmp/harden-openwrt-dropbear.sh \"$(cat ~/.ssh/id_ed25519.pub)\""
```
