#!/usr/bin/env bash
# Launch an installed SUTRAM-FS build under Xvfb and check the sidecar lifecycle.
#   smoke-linux.sh <label> <app command...>
# Requires DISPLAY to point at a running X server. Writes <label>.png and
# <label>.log into $SMOKE_OUT.
set -euo pipefail

label=$1
shift
out=${SMOKE_OUT:?}
mkdir -p "$out"

sidecar_pids() { pgrep -f 'sutramfsd --listen 127\.0\.0\.1:' || true; }

if [[ -n "$(sidecar_pids)" ]]; then
  echo "A sutramfsd sidecar is already running before $label starts" >&2
  exit 1
fi

launch() {
  "$@" >>"$out/$label.log" 2>&1 &
  app_pid=$!
  sidecar=""
  for _ in $(seq 60); do
    sidecar=$(sidecar_pids | head -n1)
    [[ -n "$sidecar" ]] && break
    kill -0 "$app_pid" 2>/dev/null || { echo "$label exited before spawning the sidecar" >&2; cat "$out/$label.log" >&2; exit 1; }
    sleep 1
  done
  [[ -n "$sidecar" ]] || { echo "$label: no sidecar after 60s" >&2; cat "$out/$label.log" >&2; exit 1; }
  port=$(tr '\0' ' ' <"/proc/$sidecar/cmdline" | sed -E 's/.*--listen 127\.0\.0\.1:([0-9]+).*/\1/')
  for _ in $(seq 30); do
    ss -Hltn "sport = :$port" | grep -q . && break
    sleep 1
  done
  ss -Hltn "sport = :$port" | grep -q . || { echo "$label: sidecar $sidecar is not listening on $port" >&2; exit 1; }
  echo "$label: app $app_pid, sidecar $sidecar listening on 127.0.0.1:$port"
}

expect_sidecar_gone() {
  for _ in $(seq 15); do
    kill -0 "$sidecar" 2>/dev/null || { echo "$label: sidecar exited after $1"; return 0; }
    sleep 1
  done
  echo "$label: sidecar $sidecar outlived the app after $1" >&2
  kill -KILL "$sidecar" 2>/dev/null || true
  exit 1
}

# Graceful exit: SIGTERM must take the sidecar down with the app.
launch "$@"
sleep 10 # let the webview paint before the screenshot
import -window root "$out/$label.png"
kill -TERM "$app_pid"
wait "$app_pid" || true
expect_sidecar_gone SIGTERM

# Crash: the /bin/sh watchdog must reap the sidecar after SIGKILL.
launch "$@"
kill -KILL "$app_pid"
wait "$app_pid" || true
expect_sidecar_gone SIGKILL
