#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT
"${CC:-cc}" -std=gnu11 -O2 -Wall -Wextra -pthread -Isrc \
    tests/log_preinit_fd0.c src/log.c src/listener.c -o "$test_dir/log_preinit_fd0"
"$test_dir/log_preinit_fd0" writable >/dev/null
"$test_dir/log_preinit_fd0" shutdown >/dev/null
printf 'pre-init fd 0 socket checks passed\n'
