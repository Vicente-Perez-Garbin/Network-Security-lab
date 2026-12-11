#!/bin/sh
# tls10-server: a OpenSSL 1.0.1 server using TLS 1.0.

set -eu

OSSL="${TLS10_OPENSSL:-/usr/local/ssl/bin/openssl}"
PORT="${TLS10_PORT:-4433}"
CERTDIR="/etc/tls10"
CAPDIR="/captures"

mkdir -p "$CERTDIR" "$CAPDIR"

# Generate a fresh self-signed certificate.
# The private key never leaves this container.
if [ ! -f "$CERTDIR/key.pem" ]; then
    "$OSSL" req -x509 -newkey rsa:2048 -nodes \
        -keyout "$CERTDIR/key.pem" -out "$CERTDIR/cert.pem" \
        -days 3650 -subj "/O=CS357 Lab/CN=tls10-server" >/dev/null 2>&1
fi

echo "[tls10-server] $("$OSSL" version)"
echo "[tls10-server] restricted to TLS 1.0; listening on 0.0.0.0:$PORT"

# Packet capture of all traffic to and from the server's port.
if command -v tcpdump >/dev/null 2>&1; then
    tcpdump -i any -U -s 0 -Z root -C 10 -W 3 \
        -w "$CAPDIR/session.pcap" "tcp port $PORT" >/dev/null 2>&1 &
    echo "[tls10-server] packet capture writing to $CAPDIR/session.pcap*"
else
    echo "[tls10-server] WARNING: tcpdump unavailable; no capture written" >&2
fi

exec "$OSSL" s_server \
    -accept "$PORT" \
    -cert "$CERTDIR/cert.pem" -key "$CERTDIR/key.pem" \
    -tls1 -www -quiet
