#!/bin/sh
# Regenerates src/management/generated.rs and src/agent/generated.rs from ../spec.
# `./regenerate.sh --check` fails instead when the committed files are stale (CI runs it).
set -eu
cd "$(dirname "$0")"
exec cargo run --quiet --locked --manifest-path codegen/Cargo.toml -- "$@"
