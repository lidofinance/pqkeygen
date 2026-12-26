#!/usr/bin/env bash
# Prints the version in Cargo.toml, which all crates of the workspace share.
set -euo pipefail
version=$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "$(dirname "$0")/../Cargo.toml")
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "version: no version in Cargo.toml: '$version'" >&2; exit 1; }
echo "$version"
