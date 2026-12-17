#!/bin/sh
# Install Alloy's read-only rsync service: a separate sshd on 127.0.0.1:2222 for one restricted account.
# Run as root on the server, from a checkout of this repository: sh deploy/alloy-sshd/install.sh
#
# What it does NOT touch: /etc/ssh/sshd_config, sshd_config.d, the system ssh service, its host keys, any
# authorized_keys of existing users, ufw, or the Cloudflare tunnel. It checks that the system sshd's effective
# config is byte-identical before and after.
#
# Undo: sh deploy/alloy-sshd/uninstall.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
command -v rrsync >/dev/null || { echo "rrsync not found (apt install rsync)" >&2; exit 1; }
id alloy >/dev/null 2>&1 || { echo "the alloy user must exist (install Alloy first)" >&2; exit 1; }

before=$(sshd -T 2>/dev/null | sha256sum)

# 1. The restricted account: no password, no home, no groups. It needs a real shell only so sshd can run the
#    forced command; ForceCommand means the shell never runs anything else.
if ! id alloy-sync >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /srv/alloy-export --shell /bin/sh --user-group alloy-sync
fi
# '*' = no password can ever match, but the account is not "locked" ('!'), which sshd without PAM would refuse
# even for public keys.
usermod -p '*' alloy-sync

# 2. Its own host key (never the system ones).
[ -f /etc/ssh/alloy_sync_host_ed25519_key ] || \
    ssh-keygen -q -t ed25519 -N '' -C "alloy-sync@$(hostname)" -f /etc/ssh/alloy_sync_host_ed25519_key
chmod 600 /etc/ssh/alloy_sync_host_ed25519_key
chmod 644 /etc/ssh/alloy_sync_host_ed25519_key.pub

# 3. Where Alloy writes the export tree and the enrolled keys (inside its own data dir), and the mount point.
install -d -o alloy -g alloy -m 0755 /var/lib/alloy/export
install -d -o alloy -g alloy -m 0750 /var/lib/alloy/ssh
[ -f /var/lib/alloy/ssh/authorized_keys ] || install -o alloy -g alloy -m 0644 /dev/null /var/lib/alloy/ssh/authorized_keys
install -d -o root -g root -m 0755 /srv/alloy-export

# 4. Config and unit.
install -o root -g root -m 0644 "$here/sshd_alloy_config" /etc/ssh/sshd_alloy_config
install -o root -g root -m 0644 "$here/alloy-sshd.service" /etc/systemd/system/alloy-sshd.service
install -d -m 0755 /run/sshd
sshd -t -f /etc/ssh/sshd_alloy_config
systemctl daemon-reload
systemctl enable --now alloy-sshd
sleep 1

after=$(sshd -T 2>/dev/null | sha256sum)
if [ "$before" != "$after" ]; then
    echo "WARNING: the system sshd's effective config changed; investigate before going on" >&2
    exit 2
fi

echo "alloy-sshd is running:"
ss -tlnp | grep ':2222 ' || { echo "not listening on 2222" >&2; exit 3; }
echo "host key (put this file's path in [export] ssh_host_key_file):"
ssh-keygen -lf /etc/ssh/alloy_sync_host_ed25519_key.pub
echo "system sshd effective config unchanged."
