#!/bin/sh
# Writes the tag of the release that HEAD needs, or nothing. HEAD needs a release when its
# Dockerfile has another version of Fil-C or of a library that tools/update-library.py
# updates than the last release. The tag is the next patch version. The workflow `tag` uses it. The clone must have all the tags.
set -eu

versions() {
  git show "$1:Dockerfile" | grep -E '^ARG (FILC|OPENSSL|LIBXML2|ZLIB|YYJSON|XMLSEC1)_VERSION='
}

# A later commit of main can have its release before the tests of HEAD are complete.
if [ -n "$(git tag --list 'v*' --contains HEAD)" ]; then
  echo "HEAD is in a release" >&2
  exit 0
fi
last="$(git tag --list 'v*' --merged HEAD --sort=-version:refname \
  | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -n 1 || true)"
if [ -z "$last" ]; then
  echo "there is no release: make the first one by hand" >&2
  exit 0
fi
if [ "$(versions "$last")" = "$(versions HEAD)" ]; then
  echo "the libraries are the ones of $last" >&2
  exit 0
fi
echo "${last%.*}.$((${last##*.} + 1))"
