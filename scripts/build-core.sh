#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
revision=$(git rev-parse --short=12 HEAD 2>/dev/null || true)
if [ -n "$revision" ] && [ -n "$(git status --porcelain)" ]; then
    revision="$revision.dirty"
fi
version=${APP_VERSION:-0.2.0-dev}
if [ -n "$revision" ]; then
    version="$version+$revision"
fi
ldflags="-s -w -X github.com/ttanga/xray-lite-gateway/internal/gateway.Version=$version"
printf '%s\n' "$version" > build/controller-version
CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -trimpath -ldflags "$ldflags" -o build/xray-lite ./cmd/xray-lite
file build/xray-lite
