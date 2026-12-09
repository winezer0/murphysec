#!/usr/bin/env bash
set -euo pipefail

goos="${GOOS:-$(go env GOOS)}"
goarch="${GOARCH:-$(go env GOARCH)}"
output="${OUTPUT:-out/murphysec-${goos}-${goarch}}"
build_version="${BUILD_VERSION:-${CI_COMMIT_TAG:-}}"

if [[ -z "$build_version" ]]; then
  commit="${CI_COMMIT_SHORT_SHA:-$(git rev-parse --short=8 HEAD)}"
  build_version="dev+${commit}"
fi

if [[ ! "$build_version" =~ ^(v[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?|dev\+[0-9a-f]{8,40})$ ]]; then
  printf 'invalid build version: %s\n' "$build_version" >&2
  exit 1
fi

buildinfo_import_path="$(go list -f '{{.ImportPath}}' ./infra/buildinfo)"
mkdir -p "$(dirname "$output")"

CGO_ENABLED="${CGO_ENABLED:-0}" GOOS="$goos" GOARCH="$goarch" \
  go build -trimpath \
    -ldflags "-s -w -X ${buildinfo_import_path}.version=${build_version} -buildid=" \
    -o "$output" .

if [[ "$goos/$goarch" == "linux/amd64" && "$(uname -s)/$(uname -m)" == "Linux/x86_64" ]]; then
  version_output="$("$output" --version)"
  if ! grep -Fq -- "murphy-cli ${build_version}" <<< "$version_output"; then
    printf 'version smoke check failed: expected murphy-cli %s in output:\n%s\n' \
      "$build_version" "$version_output" >&2
    exit 1
  fi
fi
