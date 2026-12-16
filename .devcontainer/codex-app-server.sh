#!/bin/sh
# Manages the Codex app server for the dev container. The container has no systemd, so
# postStartCommand runs this script as the remote user when the container starts.
set -eu

PATH="$HOME/.local/bin:$PATH"
export PATH

listen=${CODEX_APP_SERVER_LISTEN:-ws://127.0.0.1:4500}
state_dir=${CODEX_HOME:-$HOME/.codex}
pid_file="$state_dir/app-server-ws.pid"
log_file="$state_dir/app-server-ws.log"

running() {
  [ -r "$pid_file" ] || return 1
  pid=$(sed -n '1p' "$pid_file")
  case "$pid" in
    ''|*[!0-9]*) return 1 ;;
  esac
  kill -0 "$pid" 2>/dev/null || return 1
  if [ -r "/proc/$pid/cmdline" ]; then
    cmdline=$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null || true)
    case "$cmdline" in
      *app-server*--listen*"$listen"*) ;;
      *) return 1 ;;
    esac
  fi
}

start() {
  if running; then
    return 0
  fi
  if ! command -v codex >/dev/null 2>&1; then
    echo "codex is not installed; run .devcontainer/post-create.sh" >&2
    exit 1
  fi
  mkdir -p "$state_dir"
  rm -f "$pid_file"
  nohup codex app-server --listen "$listen" >>"$log_file" 2>&1 </dev/null &
  printf '%s\n' "$!" >"$pid_file"
  sleep 1
  if ! running; then
    echo "codex app-server failed to start; see $log_file" >&2
    tail -n 20 "$log_file" >&2 || true
    rm -f "$pid_file"
    exit 1
  fi
}

stop() {
  if ! running; then
    rm -f "$pid_file"
    return 0
  fi
  pid=$(sed -n '1p' "$pid_file")
  kill "$pid" 2>/dev/null || true
  attempts=0
  while kill -0 "$pid" 2>/dev/null && [ "$attempts" -lt 50 ]; do
    sleep 0.1
    attempts=$((attempts + 1))
  done
  if kill -0 "$pid" 2>/dev/null; then
    kill -9 "$pid" 2>/dev/null || true
  fi
  rm -f "$pid_file"
}

status() {
  if running; then
    echo "codex app-server is running for $listen (pid $(sed -n '1p' "$pid_file"))"
  else
    echo "codex app-server is not running for $listen"
    return 1
  fi
}

case "${1:-start}" in
  start) start ;;
  stop) stop ;;
  restart)
    stop
    start
    ;;
  status) status ;;
  *)
    echo "usage: $0 [start|stop|restart|status]" >&2
    exit 2
    ;;
esac
