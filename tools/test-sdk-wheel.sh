#!/bin/sh
# Runs the tests of the Python SDK with an installed wheel, in an environment of its own.
#
#   tools/test-sdk-wheel.sh DIRECTORY
#
# DIRECTORY has one wheel. The tests run in a copy of the files that they need, with no
# `python/saml_glovebox/`, so a file that the wheel does not have makes them fail.
# SAML_GLOVEBOX names the executable, and UV_PYTHON the version of Python.
set -eu

if [ $# -ne 1 ]; then
  echo "usage: tools/test-sdk-wheel.sh DIRECTORY" >&2
  exit 1
fi
wheels="$(cd "$1" && pwd)"
cd "$(dirname "$0")/.."

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/python" "$work/test"
cp openrpc.json ./*.schema.json "$work/"
cp -R sql "$work/"
cp -R test/descriptor "$work/test/"
cp -R python/tests python/scripts python/pyproject.toml python/uv.lock "$work/python/"

cd "$work/python"
uv sync --quiet --locked --all-extras --no-install-project
uv pip install --quiet --no-deps "$wheels"/*.whl
uv run --no-sync python -c '
import pathlib, saml_glovebox
path = pathlib.Path(saml_glovebox.__file__).parent
assert "site-packages" in path.parts, path
assert (path / "py.typed").is_file()
'
uv run --no-sync pytest -q -rs
# The types of the package for its users: the checker reads them only with `py.typed`.
uv pip install --quiet mypy==2.5.0
uv run --no-sync mypy --strict --no-incremental tests/typed_host.py
