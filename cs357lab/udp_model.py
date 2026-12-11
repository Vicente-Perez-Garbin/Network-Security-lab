"""A simplified UDP model for the protocol tour."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class Datagram:
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    payload: bytes


@dataclass(slots=True)
class UDPInbox:
    ip: str
    port: int
    messages: list[bytes] = field(default_factory=list)

    def receive(self, datagram: Datagram) -> bool:
        if (datagram.dst_ip, datagram.dst_port) != (self.ip, self.port):
            return False
        self.messages.append(datagram.payload)
        return True
