#!/usr/bin/env bash
set -euo pipefail

CONFIG_DIR="${HOME}/.config/colab-research-broker"
TOKEN_PATH="${BROKER_TOKEN_PATH:-${CONFIG_DIR}/token}"
SHOW_TOKEN=0
FORCE=0
COPY_CLIPBOARD=0

for arg in "$@"; do
  case "$arg" in
    --show)
      SHOW_TOKEN=1
      ;;
    --force)
      FORCE=1
      ;;
    --copy)
      COPY_CLIPBOARD=1
      ;;
    -h|--help)
      cat <<'EOF'
Usage: ./scripts/setup-token.sh [--force] [--copy] [--show]

Generates a cryptographically random 32-byte hex Bearer token at:
  ~/.config/colab-research-broker/token (chmod 600)

Options:
  --force   Overwrite an existing token file.
  --copy    Copy the token to macOS clipboard via pbcopy without printing it.
  --show    Print the token to stdout (only use when pasting interactively).
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

mkdir -p "$(dirname "$TOKEN_PATH")"
chmod 700 "$(dirname "$TOKEN_PATH")"

if [[ -f "$TOKEN_PATH" && "$FORCE" -ne 1 ]]; then
  echo "Token already exists at ${TOKEN_PATH} (pass --force to rotate)."
else
  umask 077
  node -e 'process.stdout.write(require("node:crypto").randomBytes(32).toString("hex") + "\n")' > "$TOKEN_PATH"
  chmod 600 "$TOKEN_PATH"
  echo "Generated new 64-char hex bearer token at ${TOKEN_PATH} (chmod 600)."
fi

chmod 600 "$TOKEN_PATH"

if [[ "$COPY_CLIPBOARD" -eq 1 ]]; then
  if command -v pbcopy >/dev/null 2>&1; then
    tr -d '\n' < "$TOKEN_PATH" | pbcopy
    echo "Copied bearer token to clipboard via pbcopy (token not printed)."
  else
    echo "pbcopy not available on this host." >&2
    exit 1
  fi
fi

if [[ "$SHOW_TOKEN" -eq 1 ]]; then
  tr -d '\n' < "$TOKEN_PATH"
  echo ""
else
  echo "Token hidden by default. Pass --copy (macOS clipboard) or --show to inspect it."
fi
