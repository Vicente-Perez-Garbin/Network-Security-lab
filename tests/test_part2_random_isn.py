from cs357lab.minitcp import DEFAULT_FLOW, FIXED_CLIENT_ISN, MiniTCPScenario, PublicConnectionInfo
from tests.support import submission_module


def test_policy_requests_all_32_bits_from_the_supplied_csprng() -> None:
    submission = submission_module("part2_random_isn")
    calls: list[int] = []

    def fake_randbits(width: int) -> int:
        calls.append(width)
        return 0xDEAD_BEEF

    assert submission.choose_isn(DEFAULT_FLOW, randbits=fake_randbits) == 0xDEAD_BEEF
    assert calls == [32]


def test_randomized_isn_breaks_the_old_blind_guess() -> None:
    part1 = submission_module("part1_offpath")
    part2 = submission_module("part2_random_isn")
    client_isn = part2.choose_isn(DEFAULT_FLOW, randbits=lambda width: 0xDEAD_BEEF)
    scenario = MiniTCPScenario.establish(client_isn)
    old_guess = part1.spoof_off_path(
        PublicConnectionInfo(), b"SET mascot=mallard\n"
    )

    result = scenario.deliver(old_guess)

    assert not result.accepted
    assert scenario.server.state["mascot"] == "terrier"
    assert scenario.client_isn != FIXED_CLIENT_ISN
