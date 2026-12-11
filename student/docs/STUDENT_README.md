# CS357 Network Protocol Security Lab

In this lab you will cover UDP and TCP fundamentals, explore blind off-path
and on-path injection attacks, use an LLM-assisted strategy to find a vulnerability in a real
TLS 1.0 implementation, and benchmark TLS 1.3 key exchange.

Run all commands from the top-level directory containing `compose.yaml`.

To get started:

1. Read the [assignment](../../docs/ASSIGNMENT.pdf).
2. Run `docker compose build`.
3. Run `docker compose run --rm lab python3 tools/protocol_tour.py`.
4. Run test files as you implement the three functions in
   `student/` (Parts 1–3). For example, for Part 1:

```console
docker compose run --rm lab python3 -m pytest -q tests/test_part1_offpath.py
```

5. For Part 4, refer to public TLS 1.0 resources and start investigating (see
   [tls10/README.md](../../tls10/README.md)):

```console
docker compose up -d tls10-server tls10-attacker tls10-client
docker compose exec tls10-attacker sh
```