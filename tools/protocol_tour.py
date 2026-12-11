"""Print the UDP/TCP startup messages for the start of the lab."""

from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cs357lab.minitcp import FIXED_CLIENT_ISN, MiniTCPScenario
from cs357lab.udp_model import Datagram, UDPInbox


def main() -> None:
    inbox = UDPInbox("10.0.0.20", 3570)
    datagrams = [
        Datagram("10.0.0.10", 40404, "10.0.0.20", 3570, b"first"),
        Datagram("10.0.0.10", 40404, "10.0.0.20", 3570, b"second"),
    ]
    for index in (1, 0, 1):  # Simulate reordering and duplication of the second datagram.
        inbox.receive(datagrams[index])

    print("UDP delivery chosen by the network: second, first, second")
    print("Application receives:", [message.decode() for message in inbox.messages])
    print("\nMiniTCP three-way handshake:")
    scenario = MiniTCPScenario.establish(FIXED_CLIENT_ISN)
    print(scenario.format_trace())
    print("\nBefore answering the Part 0 questions in student/docs/REPORT.md, think about which properties above provide reliability and which provide authenticity.")


if __name__ == "__main__":
    main()
