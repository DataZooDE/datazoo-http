#!/usr/bin/env bash
# Builds the scan tests against a DuckDB that is built already, and runs them:
#   run.sh <build dir> <DuckDB source> <DuckDB build> <duckdb-compat/include> [cmake options...]
# DUCKDB_TAG is read from the source tree's tag unless it is set. SCAN_TESTS: arguments for the test program.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
build="$1" source="$2" libs="$3" compat="$4"; shift 4
tag="${DUCKDB_TAG:-$(git -C "$source" describe --tags --exact-match)}"
cmake -G Ninja -S "$here" -B "$build" -DCMAKE_BUILD_TYPE=RelWithDebInfo -DDUCKDB_SOURCE="$source" -DDUCKDB_BUILD="$libs" \
  -DDUCKDB_COMPAT="$compat" -DDUCKDB_TAG="$tag" "$@" >/dev/null
cmake --build "$build" -j "${JOBS:-4}"
# shellcheck disable=SC2086
"$build/scan_tests" ${SCAN_TESTS:-}
