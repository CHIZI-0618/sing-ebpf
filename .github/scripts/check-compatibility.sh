#!/usr/bin/env bash
set -euo pipefail

# Exercise current sources with the stable dependency graph. The development
# API evolves together with its consumers.
stable=refs/remotes/origin/main
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export GOWORK=off GOFLAGS="-mod=readonly -tags=with_ebpf"
git show "$stable:go.mod" > "$tmp/stable.mod"
git show "$stable:go.sum" > "$tmp/stable.sum"
go test -modfile="$tmp/stable.mod" ./...
GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build -modfile="$tmp/stable.mod" ./...
