#!/usr/bin/env bash
set -euo pipefail

PORT="${PORT:-4789}"
TARGET_URL="http://127.0.0.1:${PORT}"

if ! command -v cloudflared >/dev/null 2>&1; then
  cat >&2 <<'EOF'
cloudflared is not installed. Install it on macOS with:
  brew install cloudflared

Then re-run ./scripts/start-tunnel.sh
EOF
  exit 1
fi

if ! curl -fsS "${TARGET_URL}/health" >/dev/null 2>&1; then
  echo "Warning: ${TARGET_URL}/health did not respond yet. Make sure ./scripts/start-broker.sh is running in another terminal." >&2
fi

if [[ -n "${CLOUDFLARED_TUNNEL_TOKEN:-}" ]]; then
  echo "Starting persistent named Cloudflare Tunnel via CLOUDFLARED_TUNNEL_TOKEN -> ${TARGET_URL}"
  exec cloudflared tunnel --no-autoupdate run --token "${CLOUDFLARED_TUNNEL_TOKEN}"
fi

if [[ -n "${CLOUDFLARED_TUNNEL_NAME:-}" ]]; then
  echo "Starting persistent named Cloudflare Tunnel '${CLOUDFLARED_TUNNEL_NAME}' -> ${TARGET_URL}"
  exec cloudflared tunnel --no-autoupdate run "${CLOUDFLARED_TUNNEL_NAME}"
fi

cat <<EOF
Starting ephemeral Cloudflare Quick Tunnel -> ${TARGET_URL}

Once cloudflared prints your https://<random>.trycloudflare.com URL:
1. Verify liveness:
     curl -fsS https://<random>.trycloudflare.com/health
2. In ChatGPT -> Plugins / Connectors -> Add Custom MCP Connector:
   - Server URL: https://<random>.trycloudflare.com/mcp
   - Authentication: OAuth
   - Run ./scripts/arm-oauth.sh locally immediately before connecting.
3. For a persistent custom hostname instead of a Quick Tunnel, create a named tunnel once:
     cloudflared tunnel login
     cloudflared tunnel create colab-research-broker
     cloudflared tunnel route dns colab-research-broker mcp-colab.<your-domain>
   Then start it with:
     CLOUDFLARED_TUNNEL_NAME=colab-research-broker ./scripts/start-tunnel.sh
EOF

exec cloudflared tunnel --no-autoupdate --url "${TARGET_URL}"
