#!/bin/sh
# Writes the tag vVERSION of the release that HEAD gets, or stops with an error.
#
#   tools/next-tag.sh 0.2.0
#
# VERSION is a valid MAJOR.MINOR.PATCH version newer than the last release, the tag does
# not exist, and HEAD is not already in a release. The job `tag` of the workflow `release`
# uses it. The clone must have all the tags.
set -eu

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
if [ -z "${1:-}" ]; then
  echo "usage: tools/next-tag.sh VERSION" >&2
  exit 1
fi
if [ -n "$(git tag --list 'v*' --contains HEAD)" ]; then
  echo "HEAD is in a release" >&2
  exit 1
fi
last="$(latest_tag)"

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
