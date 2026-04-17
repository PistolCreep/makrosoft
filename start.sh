#!/usr/bin/env bash
set -euo pipefail
export HOST="${HOST:-127.0.0.1}"
export PORT="${PORT:-3000}"
node server.js
