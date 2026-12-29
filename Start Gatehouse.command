#!/usr/bin/env sh
# Start Gatehouse on macOS or Linux. Works from a USB drive.
cd "$(dirname "$0")" || exit 1
if [ -x runtime/python/bin/python3 ]; then PY=runtime/python/bin/python3
elif command -v python3 >/dev/null 2>&1; then PY=python3
else
  echo "Gatehouse needs Python 3.10 or newer: https://www.python.org/downloads/"
  exit 1
fi
exec "$PY" -m hub.server "$@"
