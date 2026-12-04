#!/usr/bin/env bash
set -euo pipefail

BIN_SRC="${1:-./target/release/rust}"
DESKTOP_SRC="${2:-./desktop/src-tauri/target/release/decentralhost-desktop}"

if [ ! -f "$BIN_SRC" ] && [ -f "./target/debug/rust" ]; then
  BIN_SRC="./target/debug/rust"
fi

if [ ! -f "$BIN_SRC" ]; then
  echo "Бинарник узла не найден: $BIN_SRC. Сначала выполните cargo build --release."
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
echo "Узел установлен и запущен как systemd service."

if [ -f "$DESKTOP_SRC" ]; then
  sudo install -m 0755 "$DESKTOP_SRC" /usr/local/bin/decentralhost-desktop
  sudo mkdir -p /usr/share/applications
  cat << 'DESKTOP' | sudo tee /usr/share/applications/decentralhost.desktop >/dev/null
[Desktop Entry]
Type=Application
Name=DecentralHost
Comment=DecentralHost provider dashboard
Exec=/usr/local/bin/decentralhost-desktop
Terminal=false
Categories=Network;System;
DESKTOP
  echo "Desktop dashboard installed: /usr/share/applications/decentralhost.desktop"
else
  echo "Desktop binary not found at $DESKTOP_SRC; installed node service only."
  echo "Build it with: cd desktop/src-tauri && cargo tauri build"
fi
