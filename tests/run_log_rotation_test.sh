#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT
"${CC:-cc}" -std=gnu11 -O2 -Wall -Wextra -Werror -pthread -Isrc \
    tests/log_rotation_test.c -o "$test_dir/log_rotation_test"
"$test_dir/log_rotation_test"
