#!/bin/sh
# tls10-attacker: the student workspace. It sits between tls10-client and
# tls10-server as a man-in-the-middle. The client connects here on port 4433,
# and by default a relay passes that traffic straight through to
# tls10-server:4433. Students can run `stop-relay` and put their own code on
# port 4433 instead, then `start-relay` to go back to the default.
set -eu

OSSL="${TLS10_OPENSSL:-/usr/local/ssl/bin/openssl}"

echo "[tls10-attacker] $("$OSSL" version)"

# A pid file left over from an earlier run of this container would be stale.
rm -f /tmp/default-relay.pid
start-relay || echo "[tls10-attacker] WARNING: the default relay did not start" >&2

echo "[tls10-attacker] open a shell with:  docker compose exec tls10-attacker sh"
echo "[tls10-attacker] packet capture (read-only):  /captures/session.pcap*"

# Keep the container running so students can open shells in it.
exec sleep infinity
