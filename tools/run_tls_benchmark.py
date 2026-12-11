"""Build and run the CS357 TLS 1.3 key-exchange benchmark."""

from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile


GROUPS = ("X25519", "X25519MLKEM768")
HEADER = (
    "group",
    "handshakes",
    "mean_microseconds",
    "client_tls_bytes",
    "server_tls_bytes",
    "total_tls_bytes",
)


def run(command: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        stderr=subprocess.PIPE if capture else None,
    )


def supported_groups() -> str:
    try:
        result = run(["openssl", "list", "-tls1_3", "-tls-groups"], capture=True)
    except (FileNotFoundError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"could not query OpenSSL TLS groups: {error}") from error
    return result.stdout


def require_groups() -> None:
    listed = set(supported_groups().lower().replace(":", " ").split())
    missing = [group for group in GROUPS if group.lower() not in listed]
    if missing:
        version = run(["openssl", "version"], capture=True).stdout.strip()
        raise SystemExit(
            f"{version} is missing {', '.join(missing)}. "
            "Run this benchmark in the supplied Docker image (OpenSSL 3.5+)."
        )


def generate_certificate(directory: Path) -> tuple[Path, Path]:
    certificate = directory / "certificate.pem"
    private_key = directory / "private-key.pem"
    run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(private_key),
            "-out",
            str(certificate),
            "-sha256",
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=cs357-benchmark.invalid",
        ],
        capture=True,
    )
    return certificate, private_key


def compile_benchmark(root: Path, directory: Path) -> Path:
    binary = directory / "tls13-bench"
    run(
        [
            os.environ.get("CC", "cc"),
            "-O2",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            str(root / "tools" / "tls13_bench.c"),
            "-o",
            str(binary),
            "-lssl",
            "-lcrypto",
        ]
    )
    return binary


def benchmark(
    binary: Path,
    certificate: Path,
    private_key: Path,
    iterations: int,
    warmups: int,
) -> list[list[str]]:
    rows: list[list[str]] = []
    for group in GROUPS:
        result = run(
            [
                str(binary),
                str(certificate),
                str(private_key),
                group,
                str(iterations),
                str(warmups),
            ],
            capture=True,
        )
        row = result.stdout.strip().split(",")
        if len(row) != len(HEADER):
            raise SystemExit(f"unexpected benchmark output: {result.stdout!r}")
        rows.append(row)
    return rows


def write_csv(path: Path, rows: list[list[str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.writer(output)
        writer.writerow(("measured_at_utc", datetime.now(timezone.utc).isoformat()))
        writer.writerow(("platform", platform.platform()))
        writer.writerow(("openssl", run(["openssl", "version"], capture=True).stdout.strip()))
        writer.writerow(())
        writer.writerow(HEADER)
        writer.writerows(rows)


def print_table(rows: list[list[str]]) -> None:
    print("\nTLS 1.3 full-handshake results (in-memory BIO; no TCP/IP headers)")
    print(f"{'group':<20} {'mean us':>12} {'client B':>12} {'server B':>12} {'total B':>12}")
    for row in rows:
        print(f"{row[0]:<20} {row[2]:>12} {row[3]:>12} {row[4]:>12} {row[5]:>12}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--iterations", type=int, default=1_000)
    parser.add_argument("--warmups", type=int, default=50)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.iterations <= 0 or args.warmups <= 0:
        parser.error("--iterations and --warmups must be positive")
    return args


def main() -> int:
    args = parse_args()
    root = Path(__file__).resolve().parents[1]
    require_groups()
    with tempfile.TemporaryDirectory(prefix="cs357-tls-") as temporary:
        directory = Path(temporary)
        certificate, private_key = generate_certificate(directory)
        binary = compile_benchmark(root, directory)
        rows = benchmark(
            binary,
            certificate,
            private_key,
            args.iterations,
            args.warmups,
        )
    print(run(["openssl", "version"], capture=True).stdout.strip())
    print_table(rows)
    if args.output:
        write_csv(args.output, rows)
        print(f"\nWrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
