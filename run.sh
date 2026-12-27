#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

if [[ ! -x .venv/bin/python ]]; then
  echo "Virtual environment not found. Run ./install.sh first." >&2
  exit 1
fi

export CVMS_DB="${CVMS_DB:-oracle}"
export CVMS_ORACLE_THICK="${CVMS_ORACLE_THICK:-0}"
export CVMS_ORACLE_USER="${CVMS_ORACLE_USER:-team}"
export CVMS_ORACLE_PASSWORD="${CVMS_ORACLE_PASSWORD:-team123}"
export CVMS_ORACLE_DSN="${CVMS_ORACLE_DSN:-127.0.0.1:1521/FREEPDB1}"

echo "Starting CVMS on http://127.0.0.1:${PORT:-5000} (backend: $CVMS_DB, user: $CVMS_ORACLE_USER)"
exec .venv/bin/python app.py
