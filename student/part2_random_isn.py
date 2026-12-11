"""Part 2: choose an unpredictable TCP initial sequence number."""

from collections.abc import Callable
import secrets

from cs357lab.minitcp import FlowKey


def choose_isn(
    flow: FlowKey, *, randbits: Callable[[int], int] = secrets.randbits
) -> int:
    """Return an unpredictable unsigned 32-bit initial sequence number.

    ``randbits`` is a replaceable parameter so the grader can verify your
    approach without relying on statistical tests.  Do not derive the ISN
    from addresses, ports, counters, wall-clock time, or ``random``.
    """

    # Use the full 32-bit space instead of deriving the ISN from public flow data.
    return randbits(32)
