#!/usr/bin/env bash
# Runs the tests and fails when they run less than 85% of the lines we write; generated.rs is left out. Never lower it
# to make a change pass: write the test. Needs cargo-llvm-cov (cargo install cargo-llvm-cov). `./coverage.sh --html`
# writes a report of what is missing.
set -euo pipefail
cd "$(dirname "$0")"
exec cargo llvm-cov --locked --ignore-filename-regex 'generated\.rs$' --fail-under-lines 85 "$@"
