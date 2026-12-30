#!/usr/bin/env bash
# First install of Alloy on tg11 (run as root). Safe to re-run: it never touches existing keys or data.
set -euo pipefail
REPO=https://github.com/tg11-org/alloy
id alloy >/dev/null 2>&1 || useradd --system --home /var/lib/alloy --shell /usr/sbin/nologin alloy
if [ -d /opt/alloy/.git ]; then git -C /opt/alloy pull --ff-only; else git clone "$REPO" /opt/alloy; fi
python3 -m venv /opt/alloy/.venv
/opt/alloy/.venv/bin/pip install -q --upgrade pip
# Dependencies at the exact versions and file hashes of deploy/requirements.lock, then Alloy itself without resolving again.
/opt/alloy/.venv/bin/pip install -q --require-hashes -r /opt/alloy/deploy/requirements.lock
/opt/alloy/.venv/bin/pip install -q --no-deps /opt/alloy
install -d -o root -g alloy -m 0750 /etc/alloy
[ -f /etc/alloy/alloy.toml ] || install -o root -g alloy -m 0640 /opt/alloy/alloy.example.toml /etc/alloy/alloy.toml
install -d -o alloy -g alloy -m 0750 /var/lib/alloy
sudo -u alloy ALLOY_CONFIG=/etc/alloy/alloy.toml /opt/alloy/.venv/bin/alloy init
sudo -u alloy ALLOY_CONFIG=/etc/alloy/alloy.toml /opt/alloy/.venv/bin/alloy keys generate-online
install -m 0644 /opt/alloy/deploy/alloy.service /etc/systemd/system/alloy.service
systemctl daemon-reload
systemctl enable --now alloy
sleep 2
curl -fsS http://127.13.0.1:8000/healthz && echo
echo "Public keys for the root ceremony:"
cat /var/lib/alloy/keys/release.pub /var/lib/alloy/keys/timestamp.pub
