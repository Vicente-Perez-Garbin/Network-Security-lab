#!/bin/sh
# tls10-client is an honest client. 
# It repeatedly begins a TLS 1.0 session to tls10-server, and 
# sends a request carrying a sensitive session credential.
# Its connections go to TLS10_CONNECT. compose.yaml points that at
# tls10-attacker, which sits between the client and the server as a
# man-in-the-middle.
set -eu

OSSL="${TLS10_OPENSSL:-/usr/local/ssl/bin/openssl}"
HOST="${TLS10_HOST:-tls10-server}"
PORT="${TLS10_PORT:-4433}"
# Where the client actually connects. By default, that is the server itself.
CONNECT="${TLS10_CONNECT:-$HOST:$PORT}"
# The sensitive value the client sends every session.
SECRET="${CLIENT_SECRET:-FLAG{tls10-lab-session-credential}}"
INTERVAL="${TLS10_CLIENT_INTERVAL:-5}"

request() {
    printf 'GET /account HTTP/1.0\r\n'
    printf 'Host: %s\r\n' "$HOST"
    printf 'Cookie: session=%s\r\n' "$SECRET"
    printf 'Connection: close\r\n\r\n'
}

echo "[tls10-client] $("$OSSL" version); server $HOST:$PORT, connecting through $CONNECT (TLS 1.0)"

# Wait for the server to accept connections before looping.
while ! request | "$OSSL" s_client -connect "$CONNECT" -tls1 -quiet >/dev/null 2>&1; do
    echo "[tls10-client] waiting for $CONNECT ..."
    sleep 2
done
echo "[tls10-client] connected; sending a session credential every ${INTERVAL}s"

while true; do
    request | "$OSSL" s_client -connect "$CONNECT" -tls1 -quiet >/dev/null 2>&1 || true
    sleep "$INTERVAL"
done
