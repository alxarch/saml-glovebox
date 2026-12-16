#!/bin/sh
# Runs in the dev container as the remote user after the container is created.
set -eu

cd "$(dirname "$0")/.."

make --silent compile-commands

installer=$(mktemp)
trap 'rm -f "$installer"' EXIT
curl --fail --silent --show-error --location \
  --output "$installer" https://chatgpt.com/codex/install.sh

export CODEX_NOT_INTERACTIVE=1
sh "$installer"
