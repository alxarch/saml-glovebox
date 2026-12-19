#!/bin/sh
# Runs in the dev container as the remote user after the container is created.
set -eu

cd "$(dirname "$0")/.."

make --silent compile-commands
