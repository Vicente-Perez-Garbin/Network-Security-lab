# Part 4 TLS 1.0 open-ended exploration

This directory builds the TLS 1.0 implementation for Part 4: an older OpenSSL release configured to use TLS 1.0, along with a client and an attacker workspace that sits between them as a man-in-the-middle (MITM). All three of these run on an internal Docker network that blocks connections to external networks.

## Facts about the TLS 1.0 implementation:

| Property | Value |
|---|---|
| Implementation | OpenSSL, built from unmodified upstream source |
| Version | `1.0.1` (released 14 March 2012) |
| Source | `https://github.com/openssl/openssl/releases/download/OpenSSL_1_0_1/openssl-1.0.1.tar.gz` |
| Source SHA-256 | `4d9f0a594a9a89b28e1a04a9504c04104f6508ee27ad1e0efdd17a7a6dbbeeee` |
| Build target | `linux-generic64 no-asm no-shared -fcommon` (architecture-neutral) |
| Server interface | `openssl s_server -tls1 -www` on TCP port `4433` |
| Certificate | self-signed RSA-2048, generated at startup by the same build |

The `tls10-client` opens a new TLS 1.0 session every few seconds and sends a request containing a sensitive session credential. Its connections go through `tls10-attacker`, which passes them on to `tls10-server`.

## Roles and network

| Service | Role |
|---|---|
| `tls10-server` | The TLS 1.0 server. |
| `tls10-client` | An honest client that keeps sending sensitive requests. It connects to `tls10-attacker:4433` rather than straight to the server. |
| `tls10-attacker` | Your container. The client's connections arrive here on port 4433, and by default they are passed straight through to the server. You can also reach the server directly at `tls10-server:4433`. |

Note that the running attacker container has no Internet access.

You act as a **man-in-the-middle (MITM) attacker**: the client's connections go
through your container, so you can observe, block, delay, drop, or change its
traffic, and you can also open your own connections to the server. See
`docs/ASSIGNMENT.pdf`.

### Running your own code in the middle

By default, a relay in your container passes the client's traffic through
unchanged. To put your own code in its place, stop the relay, then start your
program listening on port 4433:

```console
stop-relay     # frees port 4433 in your container
# ... run your own program on port 4433 ...
start-relay    # puts the default relay back (stop your own program first)
```

While nothing is listening on port 4433, the client's connections fail and it
tries again a few seconds later.

### Packet capture

`tls10-server` runs `tcpdump` and writes a live capture of all traffic on its port 4433, which the
attacker container can **read** at:

```text
/captures/session.pcap*
```

## Running it

```console
docker compose up -d tls10-server tls10-attacker tls10-client
docker compose exec tls10-attacker sh
# ... your investigation ...
exit
docker compose down
```
