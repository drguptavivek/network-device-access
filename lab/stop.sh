#!/usr/bin/env bash
# Stop the emulators started by start.sh.
cd "$(dirname "$0")/.work" 2>/dev/null || exit 0
for f in *.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null && echo "stopped ${f%.pid}"; rm -f "$f"; done
