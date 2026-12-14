#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
TOKEN_PATH="${BROKER_TOKEN_PATH:-${HOME}/.config/colab-research-broker/token}"

if [[ -z "${BROKER_AUTH_TOKEN:-}" && ! -f "$TOKEN_PATH" ]]; then
  echo "No broker token found at ${TOKEN_PATH}. Run ./scripts/setup-token.sh first." >&2
  exit 1
fi

cd "$ROOT_DIR"

if [[ ! -d "${ROOT_DIR}/node_modules" ]]; then
  echo "Dependencies missing. Run: CI=1 NO_COLOR=1 pnpm install" >&2
  exit 1
fi

if [[ ! -f "${ROOT_DIR}/dist/index.js" ]]; then
  echo "Building TypeScript output..."
  pnpm build > /tmp/colab-broker-build.log 2>&1
fi

export HOST="${HOST:-127.0.0.1}"
export PORT="${PORT:-4789}"
export GLOBAL_CU_CAP="${GLOBAL_CU_CAP:-225.0}"

echo "Starting colab-research-broker on http://${HOST}:${PORT} (GLOBAL_CU_CAP=${GLOBAL_CU_CAP} CU)..."
exec node "${ROOT_DIR}/dist/index.js"
