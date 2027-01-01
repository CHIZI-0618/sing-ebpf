#!/usr/bin/env bash
set -euo pipefail

# Compare the public module with the released API, independently of dev HEAD.
release=v0.1.0-beta.9
module=github.com/CHIZI-0618/sing-ebpf
stable=refs/remotes/origin/main
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/release"
git archive "$release" | tar -xC "$tmp/release"
export GOWORK=off GOFLAGS="-mod=readonly -tags=with_ebpf"
(cd "$tmp/release" && apidiff -m -w "$tmp/release.api" "$module")
changes=$(apidiff -m -incompatible "$tmp/release.api" "$module")
if [[ -n "$changes" ]]; then
  echo "$changes"
  exit 1
fi

# main carries the stable dependency commit over the last release.
test "$(git rev-parse "$stable^")" = "$(git rev-parse "$release^{commit}")"
git diff --exit-code "$release" "$stable" -- . ':(exclude)go.mod' ':(exclude)go.sum'
git show "$stable:go.mod" > "$tmp/stable.mod"
git show "$stable:go.sum" > "$tmp/stable.sum"
go test -modfile="$tmp/stable.mod" ./...
GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build -modfile="$tmp/stable.mod" ./...
