#!/usr/bin/env bash
# Version: 1.1.0
# Created: 2026-12-21 15:00:00 MSK
# Modified: 2026-12-21 18:04:43 MSK
# One-time installer for ru1-build-agent on the existing VPS.
# Does NOT touch phone bridge relay, Nginx or Docker configuration.
# Run as root: bash install.sh
set -euo pipefail

if [[ $(id -u) -ne 0 ]]; then
  echo "run as root" >&2
  exit 1
fi

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR=/opt/ru1-agent
CONF_DIR=/etc/ru1-agent
PORT=8443

echo "[1/7] packages"
export DEBIAN_FRONTEND=noninteractive
if ! command -v python3 >/dev/null || ! command -v openssl >/dev/null \
  || ! command -v ssh >/dev/null || ! command -v puttygen >/dev/null; then
  apt-get update -qq
  apt-get install -y -qq python3 openssl openssh-client putty-tools
fi

echo "[2/7] user and directories"
if ! id ru1agent >/dev/null 2>&1; then
  useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin ru1agent
fi
install -d -m 0755 -o ru1agent -g ru1agent "$APP_DIR" "$APP_DIR/bin"
install -d -m 0700 -o ru1agent -g ru1agent "$APP_DIR/jobs"
install -d -m 0700 -o ru1agent -g ru1agent "$CONF_DIR"

echo "[3/7] agent and allowlist"
install -m 0644 -o ru1agent -g ru1agent "$SRC_DIR/agent.py" "$APP_DIR/bin/agent.py"
if [[ ! -f "$CONF_DIR/allowlist.conf" ]]; then
  install -m 0600 -o ru1agent -g ru1agent "$SRC_DIR/allowlist.conf" "$CONF_DIR/allowlist.conf"
fi

echo "[4/7] token (generated once, printed once)"
if [[ ! -f "$CONF_DIR/token" ]]; then
  openssl rand -hex 32 > "$CONF_DIR/token"
fi
chown ru1agent:ru1agent "$CONF_DIR/token"
chmod 0600 "$CONF_DIR/token"

echo "[5/7] self-signed certificate (client pins its SHA-256 fingerprint)"
if [[ ! -f "$CONF_DIR/agent-cert.pem" ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
    -subj "/CN=ru1-build-agent" \
    -keyout "$CONF_DIR/agent-key.pem" -out "$CONF_DIR/agent-cert.pem" 2>/dev/null
fi
chown ru1agent:ru1agent "$CONF_DIR/agent-cert.pem" "$CONF_DIR/agent-key.pem"
chmod 0600 "$CONF_DIR/agent-key.pem"
FINGERPRINT=$(openssl x509 -in "$CONF_DIR/agent-cert.pem" -noout -fingerprint -sha256 | cut -d= -f2)

echo "[6/7] systemd unit"
cat > /etc/systemd/system/ru1-agent.service <<UNIT
[Unit]
Description=RU1 build agent (MCP over HTTPS)
After=network.target

[Service]
Type=simple
User=ru1agent
Group=ru1agent
ExecStart=/usr/bin/python3 $APP_DIR/bin/agent.py --bind 0.0.0.0 --port $PORT \
  --token-file $CONF_DIR/token --jobs $APP_DIR/jobs \
  --allowlist $CONF_DIR/allowlist.conf \
  --cert $CONF_DIR/agent-cert.pem --key $CONF_DIR/agent-key.pem
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=$APP_DIR/jobs
ProtectHome=true
LimitNOFILE=4096

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now ru1-agent
sleep 1
systemctl is-active --quiet ru1-agent

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow ${PORT}/tcp comment 'ru1-build-agent'
fi

echo "[7/7] self-test"
python3 - "$CONF_DIR/token" "$PORT" <<'PY'
import json, sys, urllib.request
token = open(sys.argv[1]).read().strip()
port = sys.argv[2]
import ssl
ctx = ssl._create_unverified_context()
req = urllib.request.Request(f"https://127.0.0.1:{port}/mcp",
    data=json.dumps({"jsonrpc":"2.0","id":1,"method":"tools/list"}).encode(),
    headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"})
with urllib.request.urlopen(req, context=ctx, timeout=10) as r:
    body = json.load(r)
tools = [t["name"] for t in body["result"]["tools"]]
assert len(tools) == 9, tools
print("self-test OK: tools/list =", ",".join(tools))
PY

IP=$(curl -s -m 8 https://api.ipify.org || hostname -I | awk '{print $1}')
echo
echo "================ RU1 AGENT READY ================"
echo "URL:        https://${IP}:${PORT}/mcp"
echo "TOKEN:      $(cat "$CONF_DIR/token")"
echo "FINGERPRINT (SHA-256): ${FINGERPRINT}"
echo "Transfer these three values to Kimi via a protected file."
echo "Token is stored at ${CONF_DIR}/token (0600) and is not shown again by this script."
echo "Phone bridge relay/Nginx/Docker were not modified."
echo "================================================="
