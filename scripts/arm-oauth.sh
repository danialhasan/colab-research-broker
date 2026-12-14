#!/usr/bin/env bash
set -euo pipefail
umask 077

state_path="${BROKER_STATE_PATH:-${HOME}/.config/colab-research-broker/state.json}"
dir="$(dirname "$state_path")"
mkdir -p "$dir"
tmp="$(mktemp "$dir/.oauth-arm.XXXXXXXX")"
trap 'rm -f "$tmp"' EXIT
chmod 600 "$tmp"
node -e 'process.stdout.write(JSON.stringify({expiresAt: Date.now() + 180000}) + "\n")' > "$tmp"
mv -f "$tmp" "$dir/oauth-arm.json"
echo "OAuth pairing is open for one authorization within three minutes."
