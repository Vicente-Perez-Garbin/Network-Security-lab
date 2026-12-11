from cs357lab.minitcp import Flag, MiniTCPScenario, Segment, add32
from tests.support import submission_module


PAYLOAD = b"SET mascot=capybara\n"


def test_observer_can_inject_despite_random_isn() -> None:
    submission = submission_module("part3_onpath")
    scenario = MiniTCPScenario.establish(0xA73C_19E2, server_isn=0x0B54_91D0)

    spoof = submission.spoof_on_path(scenario.visible_trace(), PAYLOAD)
    result = scenario.deliver(spoof)

    assert result.accepted, result.reason
    assert scenario.server.state["mascot"] == "capybara"


def test_observer_tracks_already_delivered_client_bytes() -> None:
    submission = submission_module("part3_onpath")
    scenario = MiniTCPScenario.establish(0xFFFF_FFFC, server_isn=91)
    legitimate = Segment(
        scenario.flow.client_ip,
        scenario.flow.client_port,
        scenario.flow.server_ip,
        scenario.flow.server_port,
        add32(scenario.client_isn, 1),
        ack=add32(scenario.server_isn, 1),
        flags=Flag.ACK | Flag.PSH,
        payload=b"PING",
    )
    assert scenario.deliver(legitimate).accepted

    spoof = submission.spoof_on_path(scenario.visible_trace(), PAYLOAD)
    result = scenario.deliver(spoof)

    assert result.accepted, result.reason
    assert spoof.seq == 1  # Check that 32-bit sequence numbers wrap around.
