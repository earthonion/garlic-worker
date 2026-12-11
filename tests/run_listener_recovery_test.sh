#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT
"${CC:-cc}" -std=gnu11 -O2 -Wall -Wextra -Isrc \
    -Dsocket=mock_socket -Dsetsockopt=mock_setsockopt -Dbind=mock_bind \
    -Dlisten=mock_listen -Daccept=mock_accept -Dclose=mock_close \
    -Dsleep=mock_sleep -Dtime=mock_time -c src/listener.c -o "$test_dir/listener.o"
"${CC:-cc}" -std=gnu11 -O2 -Wall -Wextra -Isrc \
    tests/listener_recovery_test.c "$test_dir/listener.o" -o "$test_dir/listener_test"
"$test_dir/listener_test"
