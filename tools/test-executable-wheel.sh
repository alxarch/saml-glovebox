#!/bin/sh
# Installs the wheel of saml-glovebox-bin with pip and with uv, and starts its executable.
#
#   tools/test-executable-wheel.sh WHEEL EXECUTABLE VERSION
#
# EXECUTABLE is the file that the wheel was made of. The installed file must have the same
# bytes, because the attestation of the release is for them. It needs uv, and Linux on the
# architecture of the wheel.
set -eu

if [ $# -ne 3 ]; then
  echo "usage: tools/test-executable-wheel.sh WHEEL EXECUTABLE VERSION" >&2
  exit 1
fi
wheel="$(realpath "$1")"
executable="$(realpath "$2")"
version="$3"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"

# Examines the installation that the Python command after the name can import.
examine() {
  name="$1"
  shift
  path="$("$@" -c 'import saml_glovebox_bin; print(saml_glovebox_bin.find_executable())')"
  case "$path" in
    "$work"/*) ;;
    *) echo "$name: the executable is not in the installation: $path" >&2; exit 1 ;;
  esac
  cmp "$path" "$executable"
  "$path" version | grep -qxF "saml-glovebox $version" || {
    echo "$name: the executable does not have the version $version" >&2
    exit 1
  }
  echo "$name: OK"
}

uv venv --quiet --seed pip
pip/bin/python -m pip install --quiet --no-index "$wheel"
examine pip pip/bin/python

pip/bin/python -m pip install --quiet --no-index --target target "$wheel"
examine "pip --target" env PYTHONPATH="$work/target" python3 -S

uv venv --quiet uv
uv pip install --quiet --python uv/bin/python --no-index "$wheel"
examine uv uv/bin/python
