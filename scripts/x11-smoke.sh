#!/usr/bin/env bash
set -euo pipefail

export XDG_CONFIG_HOME
XDG_CONFIG_HOME=$(mktemp -d)
app_pid=
wm_pid=
cleanup() {
  if [[ -n "$app_pid" ]]; then kill "$app_pid" 2>/dev/null || true; fi
  if [[ -n "$wm_pid" ]]; then kill "$wm_pid" 2>/dev/null || true; fi
}
trap cleanup EXIT

openbox &
wm_pid=$!
"$1" &
app_pid=$!
window=$(timeout 25s xdotool search --sync --onlyvisible --pid "$app_pid" --name '^SSH Config Explorer$' | head -n 1)
xdotool getwindowgeometry "$window"
xdotool windowactivate --sync "$window"
xdotool key --window "$window" alt+F4
for attempt in {1..30}; do
  if ! kill -0 "$app_pid" 2>/dev/null; then
    wait "$app_pid"
    app_pid=
    exit 0
  fi
  sleep 0.25
done
echo 'Window did not close cleanly' >&2
exit 1
