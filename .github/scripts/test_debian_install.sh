#!/bin/bash
# Run from the repository root with an image name and the downloaded .deb.
set -euo pipefail

if [[ $# != 2 || ! -f $2 ]]; then
    echo "Usage: $0 IMAGE PACKAGE.deb" >&2
    exit 2
fi

container=$(docker run -d -e DEBIAN_FRONTEND=noninteractive "$1" sleep infinity)
trap 'docker rm -f "$container" >/dev/null' EXIT
docker cp "$2" "$container:/tmp/logsentry.deb"
docker cp debian/tests/smoke "$container:/tmp/smoke"
docker exec "$container" sh -ec '
    cat /etc/os-release
    # Minimal images can exclude documentation during unpacking.
    echo "path-include=/usr/share/man/man1/logsentry.1.gz" > /etc/dpkg/dpkg.cfg.d/zz-logsentry
    apt-get update -qq
    apt-get install -y --no-install-recommends man-db /tmp/logsentry.deb
    dpkg-query -W logsentry python3 python3-requests
    test "$(command -v logsentry)" = /usr/bin/logsentry
'

docker network disconnect bridge "$container"
docker exec -u nobody "$container" /tmp/smoke
docker exec "$container" sh -ec '
    apt-get purge -y logsentry
    test ! -e /usr/bin/logsentry
    test ! -e /usr/share/man/man1/logsentry.1.gz
    test ! -e /usr/share/logsentry/examples/auth.log
'
