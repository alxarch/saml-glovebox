#!/bin/sh
# Runs the static analyzer of the Fil-C compiler and clang-tidy on one source file:
#
#     CXX=... CLANG_TIDY=... ANALYZE_FLAGS=... LINT_ANALYZER_CONFIG=... LINT_TIDY_FLAGS=... \
#       tools/lint-file.sh src/keys.cpp
#
# `make lint` runs it for each file. With LINT_CACHE=DIR, a file that passed is not checked
# again while nothing that the two tools read has changed. The name of the record in DIR is a
# SHA-256 of all of it: the bytes of the source file and of each header and #embed file that it
# includes (also those of the libraries and of the compiler), the options, .clang-tidy, this
# script, and the versions of the two tools. The times of the files are not in it, so the
# record is correct in a new checkout. Only a pass is recorded: a file with a problem is
# checked each time.
set -eu
file=$1
CLANG_TIDY=${CLANG_TIDY:-clang-tidy}
# The options of the analyzer only (Makefile, ANALYZER_CONFIG). -analyzer-werror: a finding
# of the analyzer is an error and stops `make lint`. -Werror alone does not do that.
LINT_ANALYZER_CONFIG=${LINT_ANALYZER_CONFIG:-}
# The doctest assertion macros allocate a String for the expression text. The static analyzer
# reports a false leak in the copy of that String at every CHECK or CHECK_EQ. The test sources
# do not run that checker; the production sources do.
case "$file" in
  src/testing/*)
    LINT_ANALYZER_CONFIG="$LINT_ANALYZER_CONFIG -Xclang -analyzer-disable-checker -Xclang cplusplus.NewDeleteLeaks"
    ;;
esac

# The options have quotes ('"0.0.0"'), so `eval` reads them as the shell of make does.
check() {
  analyzer_start=$(date +%s%N)
  eval "$CXX --analyze --analyzer-output text -Werror -Xclang -analyzer-werror $LINT_ANALYZER_CONFIG $ANALYZE_FLAGS \"\$file\" -o /dev/null"
  analyzer_end=$(date +%s%N)
  eval "$CLANG_TIDY --quiet \"\$file\" -- $LINT_TIDY_FLAGS"
  clang_tidy_end=$(date +%s%N)
  analyzer_ms=$(((analyzer_end - analyzer_start) / 1000000))
  clang_tidy_ms=$(((clang_tidy_end - analyzer_end) / 1000000))
  echo "checked $file analyzer=${analyzer_ms}ms clang-tidy=${clang_tidy_ms}ms"
}

if [ -z "${LINT_CACHE:-}" ]; then
  check
  exit 0
fi

# -M writes a make rule, "file.o: file.cpp header.hpp ...", with a "\" at the end of a line.
# A file that is not found stops the script: the record would not be complete.
rule=$(eval "$CXX $ANALYZE_FLAGS -M \"\$file\"")
inputs=$(printf '%s\n' "$rule" | sed -e '1s/^[^:]*://' -e 's/\\$//' | tr -s ' ' '\n' | sed '/^$/d')
digests=$(printf '%s\n' "$inputs" | sort -u | xargs sha256sum .clang-tidy "$0")
versions=$("$CXX" --version; "$CLANG_TIDY" --version)
record=$(printf '%s\n' "$file" "$digests" "$versions" "$ANALYZE_FLAGS" "$LINT_ANALYZER_CONFIG" "$LINT_TIDY_FLAGS" \
  | sha256sum | cut -d ' ' -f 1)

if [ -e "$LINT_CACHE/$record" ]; then
  # The time of the record tells when it was used: `make lint` removes the old ones.
  touch "$LINT_CACHE/$record"
  exit 0
fi
check
mkdir -p "$LINT_CACHE"
echo "$file" >"$LINT_CACHE/$record"
