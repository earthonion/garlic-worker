#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"; rm -f tests/.tcp-download-fixture' EXIT
"${CC:-cc}" -std=gnu11 -O2 -Wall -Wextra -Werror -pthread -Isrc \
    src/tcp.c tests/tcp_download_test.c -o "$test_dir/tcp_download_test"
"$test_dir/tcp_download_test"
