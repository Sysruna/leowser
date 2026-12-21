#!/bin/bash
# Start the container-local Tor daemon (best effort: the agent still serves
# direct traffic if tor fails to start), then exec uvicorn as PID 1's child.
set -u
if command -v tor >/dev/null 2>&1; then
  mkdir -p /tmp/tor-data
  tor -f /app/torrc >/tmp/tor-console.log 2>&1 &
fi
exec uvicorn main:app --host 0.0.0.0 --port 8000 --workers 1 --timeout-keep-alive 75
