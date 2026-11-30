#!/usr/bin/env bash
set -euo pipefail

BIN_SRC="${1:-./target/release/rust}"
if [ ! -f "$BIN_SRC" ] && [ -f "./target/debug/rust" ]; then
  BIN_SRC="./target/debug/rust"
fi

if [ ! -f "$BIN_SRC" ]; then
  echo "Бинарник не найден: $BIN_SRC. Сначала выполните 'cargo build --release'."
  exit 1
fi

sudo install -m 0755 "$BIN_SRC" /usr/local/bin/decentralhost
sudo mkdir -p /var/lib/decentralhost

cat << 'UNIT' | sudo tee /etc/systemd/system/decentralhost.service >/dev/null
[Unit]
Description=DecentralHost P2P Compute Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/var/lib/decentralhost
ExecStart=/usr/local/bin/decentralhost
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT

sudo systemctl daemon-reload
sudo systemctl enable --now decentralhost.service
echo "Установлено и запущено: systemctl status decentralhost.service"
