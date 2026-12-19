#!/bin/sh
# Writes the tag of the release that HEAD needs, or nothing.
#
# With no argument, HEAD needs a release when its Dockerfile has another version of Fil-C
# or of a library that tools/update-library.py updates than the last release. The tag is
# the next patch version.
#
# With VERSION, writes vVERSION when it is a valid MAJOR.MINOR.PATCH version newer than
# the last release, the tag does not exist, and HEAD is not already in a release. The
# job `tag` of the workflow `release` uses both forms. The clone must have all the tags.
set -eu

versions() {
  git show "$1:Dockerfile" | grep -E '^ARG (FILC|OPENSSL|LIBXML2|ZLIB|YYJSON|XMLSEC1)_VERSION='
}

latest_tag() {
  git tag --list 'v*' --merged HEAD --sort=-version:refname \
    | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -n 1 || true
}

is_newer() {
  python3 - "$1" "$2" <<'PY'
import sys


def parts(value):
    return tuple(int(part) for part in value.removeprefix("v").split("."))


raise SystemExit(0 if parts(sys.argv[1]) < parts(sys.argv[2]) else 1)
PY
}

# A later commit of main can have its release before the tests of HEAD are complete.
if [ -n "$(git tag --list 'v*' --contains HEAD)" ]; then
  echo "HEAD is in a release" >&2
  if [ -n "${1:-}" ]; then
    exit 1
  fi
  exit 0
fi
last="$(latest_tag)"

if [ -n "${1:-}" ]; then
  version="${1#v}"
  pattern='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
  if ! printf '%s\n' "$version" | grep -Eq "$pattern"; then
    echo "the version must be MAJOR.MINOR.PATCH: $1" >&2
    exit 1
  fi
  tag="v$version"
  if git show-ref --verify --quiet "refs/tags/$tag"; then
    echo "the tag $tag already exists" >&2
    exit 1
  fi
  if [ -n "$last" ] && ! is_newer "$last" "$tag"; then
    echo "the version $tag is not newer than $last" >&2
    exit 1
  fi
  echo "$tag"
  exit 0
fi

if [ -z "$last" ]; then
  echo "there is no release: make the first one by hand" >&2
  exit 0
fi
if [ "$(versions "$last")" = "$(versions HEAD)" ]; then
  echo "the libraries are the ones of $last" >&2
  exit 0
fi
echo "${last%.*}.$((${last##*.} + 1))"
