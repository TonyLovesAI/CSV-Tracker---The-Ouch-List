#!/usr/bin/env bash
cd "$(dirname "$0")"
( sleep 2; (xdg-open http://localhost:8666 || open http://localhost:8666) >/dev/null 2>&1 ) &
exec python3 ouch_server.py "$@"
