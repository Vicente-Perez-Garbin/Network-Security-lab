"""A simplified representation of fundamental TCP concepts for this lab.

MiniTCP emulates: a three-way handshake, 32-bit sequence spaces, in-order
delivery, spoofed TCP segments, and ACKs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntFlag
from typing import Iterable


SEQ_MODULUS = 1 << 32
FIXED_CLIENT_ISN = 0x1234_0000
FIXED_SERVER_ISN = 0xCAFE_0000


def add32(value: int, amount: int) -> int:
    return (value + amount) % SEQ_MODULUS


class Flag(IntFlag):
    SYN = 1
    ACK = 2
    FIN = 4
    RST = 8
    PSH = 16


@dataclass(frozen=True, slots=True)
class FlowKey:
    client_ip: str
    client_port: int
    server_ip: str
    server_port: int

    def __post_init__(self) -> None:
        for name, port in (
            ("client_port", self.client_port),
            ("server_port", self.server_port),
        ):
            if not 0 < port < 65_536:
                raise ValueError(f"{name} must be between 1 and 65535")


DEFAULT_FLOW = FlowKey("10.0.0.10", 40_404, "10.0.0.20", 3_570)


@dataclass(frozen=True, slots=True)
class Segment:
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    seq: int
    ack: int = 0
    flags: Flag = Flag(0)
    payload: bytes = b""

    def __post_init__(self) -> None:
        if not 0 <= self.seq < SEQ_MODULUS:
            raise ValueError("seq must be an unsigned 32-bit value")
        if not 0 <= self.ack < SEQ_MODULUS:
            raise ValueError("ack must be an unsigned 32-bit value")
        if not isinstance(self.payload, bytes):
            raise TypeError("payload must be bytes")

    @property
    def sequence_length(self) -> int:
        return len(self.payload) + bool(self.flags & Flag.SYN) + bool(
            self.flags & Flag.FIN
        )

    def is_client_to_server(self, flow: FlowKey) -> bool:
        return (
            self.src_ip,
            self.src_port,
            self.dst_ip,
            self.dst_port,
        ) == (
            flow.client_ip,
            flow.client_port,
            flow.server_ip,
            flow.server_port,
        )

    def short(self) -> str:
        names = [flag.name for flag in Flag if self.flags & flag]
        flag_text = "+".join(names) or "NONE"
        body = self.payload.decode("ascii", errors="backslashreplace").rstrip()
        suffix = f" data={body!r}" if body else ""
        return (
            f"{self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} "
            f"[{flag_text}] seq={self.seq} ack={self.ack}{suffix}"
        )


@dataclass(frozen=True, slots=True)
class PublicConnectionInfo:
    """Public information available to the Part 1 off-path attacker."""

    flow: FlowKey = DEFAULT_FLOW
    documented_client_isn: int = FIXED_CLIENT_ISN
    documented_server_isn: int = FIXED_SERVER_ISN


@dataclass(frozen=True, slots=True)
class ReceiveResult:
    accepted: bool
    reason: str


@dataclass(slots=True)
class MiniTCPServer:
    flow: FlowKey
    expected_client_seq: int
    next_server_seq: int
    state: dict[str, str] = field(default_factory=lambda: {"mascot": "terrier"})
    events: list[str] = field(default_factory=list)

    def receive(self, segment: Segment) -> ReceiveResult:
        if not segment.is_client_to_server(self.flow):
            return ReceiveResult(False, "wrong four-tuple")
        if not segment.flags & Flag.ACK:
            return ReceiveResult(False, "established data must carry ACK")
        if int(segment.flags) & ~int(Flag.ACK | Flag.PSH):
            return ReceiveResult(False, "established data may carry only ACK and optional PSH")
        if segment.seq != self.expected_client_seq:
            return ReceiveResult(
                False,
                f"expected seq {self.expected_client_seq}, got {segment.seq}",
            )
        if segment.ack != self.next_server_seq:
            return ReceiveResult(
                False,
                f"expected ack {self.next_server_seq}, got {segment.ack}",
            )

        self.expected_client_seq = add32(
            self.expected_client_seq, segment.sequence_length
        )
        if segment.payload:
            self._deliver(segment.payload)
        return ReceiveResult(True, "accepted in sequence")

    def _deliver(self, payload: bytes) -> None:
        try:
            command = payload.decode("ascii")
        except UnicodeDecodeError:
            self.events.append("application rejected non-ASCII data")
            return

        if not command.endswith("\n") or not command.startswith("SET "):
            self.events.append(f"application rejected {command!r}")
            return
        assignment = command[4:-1]
        if "=" not in assignment:
            self.events.append(f"application rejected {command!r}")
            return
        key, value = assignment.split("=", 1)
        if key != "mascot" or not value or len(value) > 24:
            self.events.append(f"application rejected {command!r}")
            return
        self.state[key] = value
        self.events.append(f"set {key}={value}")


@dataclass(slots=True)
class MiniTCPScenario:
    """An established MiniTCP connection."""

    flow: FlowKey
    client_isn: int
    server_isn: int
    server: MiniTCPServer
    trace: list[Segment]

    @classmethod
    def establish(
        cls,
        client_isn: int,
        *,
        flow: FlowKey = DEFAULT_FLOW,
        server_isn: int = FIXED_SERVER_ISN,
    ) -> "MiniTCPScenario":
        client_next = add32(client_isn, 1)
        server_next = add32(server_isn, 1)
        syn = Segment(
            flow.client_ip,
            flow.client_port,
            flow.server_ip,
            flow.server_port,
            client_isn,
            flags=Flag.SYN,
        )
        syn_ack = Segment(
            flow.server_ip,
            flow.server_port,
            flow.client_ip,
            flow.client_port,
            server_isn,
            ack=client_next,
            flags=Flag.SYN | Flag.ACK,
        )
        ack = Segment(
            flow.client_ip,
            flow.client_port,
            flow.server_ip,
            flow.server_port,
            client_next,
            ack=server_next,
            flags=Flag.ACK,
        )
        return cls(
            flow=flow,
            client_isn=client_isn,
            server_isn=server_isn,
            server=MiniTCPServer(flow, client_next, server_next),
            trace=[syn, syn_ack, ack],
        )

    def deliver(self, segment: Segment) -> ReceiveResult:
        self.trace.append(segment)
        return self.server.receive(segment)

    def visible_trace(self) -> tuple[Segment, ...]:
        """Return the packet trace for an on-path observer."""

        return tuple(self.trace)

    def format_trace(self, packets: Iterable[Segment] | None = None) -> str:
        chosen = self.trace if packets is None else packets
        return "\n".join(f"{index:>2}: {packet.short()}" for index, packet in enumerate(chosen))
