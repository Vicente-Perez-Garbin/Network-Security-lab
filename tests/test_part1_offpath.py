from cs357lab.minitcp import (
    FIXED_CLIENT_ISN,
    MiniTCPScenario,
    PublicConnectionInfo,
)
from tests.support import submission_module


PAYLOAD = b"SET mascot=mallard\n"


def test_blind_spoof_is_accepted_on_predictable_connection() -> None:
    submission = submission_module("part1_offpath")
    scenario = MiniTCPScenario.establish(FIXED_CLIENT_ISN)

    spoof = submission.spoof_off_path(PublicConnectionInfo(), PAYLOAD)
    result = scenario.deliver(spoof)

    assert result.accepted, result.reason
    assert scenario.server.state["mascot"] == "mallard"


def test_blind_spoof_contains_the_requested_bytes() -> None:
    submission = submission_module("part1_offpath")
    spoof = submission.spoof_off_path(PublicConnectionInfo(), PAYLOAD)
    assert spoof.payload == PAYLOAD
