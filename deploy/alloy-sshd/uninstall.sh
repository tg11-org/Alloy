#!/bin/sh
# Remove Alloy's read-only rsync service. Leaves the system sshd, Alloy and its data alone.
set -eu
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
systemctl disable --now alloy-sshd 2>/dev/null || true
rm -f /etc/systemd/system/alloy-sshd.service /etc/ssh/sshd_alloy_config
systemctl daemon-reload
userdel alloy-sync 2>/dev/null || true
echo "removed alloy-sshd and the alloy-sync account."
echo "kept: /etc/ssh/alloy_sync_host_ed25519_key* (delete to rotate), /var/lib/alloy/export, /var/lib/alloy/ssh"
