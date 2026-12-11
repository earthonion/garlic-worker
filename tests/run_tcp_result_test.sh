#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"; rm -f tests/.tcp-result-fixture' EXIT
"${CC:-cc}" -std=c11 -O2 -Wall -Wextra -Werror -Isrc \
    src/tcp_result.c tests/tcp_result_test.c -o "$test_dir/tcp_result_test"
"$test_dir/tcp_result_test"
