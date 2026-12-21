#!/bin/bash
# Build the checked-out commit and test the resulting package in a fresh system.
set -euo pipefail

output=$(mktemp -d "${RUNNER_TEMP:-/tmp}/logsentry-debian-XXXXXX")
echo "Debian artifacts: $output"
image=debian:trixie

git archive HEAD | docker run --rm -i -e DEBIAN_FRONTEND=noninteractive \
    --mount "type=bind,src=$output,dst=/artifacts" "$image" bash -ec '
    mkdir -p /build/source
    cd /build/source
    tar -xf -
    apt-get update -qq
    apt-get install -y --no-install-recommends build-essential dpkg-dev lintian
    apt-get build-dep -y --no-install-recommends ./
    dpkg-checkbuilddeps

    version=$(dpkg-parsechangelog -S Version)
    upstream=$(python3 -c "import tomllib; print(tomllib.load(open(\"pyproject.toml\", \"rb\"))[\"project\"][\"version\"])")
    if [ "${version%-*}" != "$upstream" ]; then
        echo "Debian version $version does not match Python version $upstream" >&2
        exit 1
    fi
    cd /build
    mv source "logsentry-$upstream"
    tar --exclude="logsentry-$upstream/debian" -czf "logsentry_$upstream.orig.tar.gz" "logsentry-$upstream"
    chown -R nobody:nogroup /build
    cd "logsentry-$upstream"
    runuser -u nobody -- dpkg-buildpackage -us -uc
    cd ..
    runuser -u nobody -- lintian --fail-on error ./*.changes
    cp ./*.deb ./*.dsc ./*.tar.* ./*.changes ./*.buildinfo /artifacts/
'

docker run --rm -e DEBIAN_FRONTEND=noninteractive \
    --mount "type=bind,src=$output,dst=/artifacts,readonly" "$image" bash -ec '
    apt-get update -qq
    apt-get install -y --no-install-recommends autopkgtest
    cd /artifacts
    autopkgtest ./*.deb ./*.dsc -- null
'

if [[ -n ${GITHUB_OUTPUT:-} ]]; then
    echo "directory=$output" >> "$GITHUB_OUTPUT"
fi
