#!/usr/bin/env bash
set -euo pipefail
TUNNEL_URL=$(grep -Eo 'https://[a-z0-9-]+\.trycloudflare\.com' /tmp/colab-tunnel.log | head -n 1)
if [ -z "${TUNNEL_URL:-}" ]; then
  echo "No active trycloudflare tunnel URL found in /tmp/colab-tunnel.log" >&2
  exit 1
fi
printf '%s/mcp' "$TUNNEL_URL" | pbcopy
echo "Copied the MCP URL for OAuth pairing to the clipboard."
