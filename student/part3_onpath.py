"""Part 3: spoof a segment after passively observing the packet trace."""

from collections.abc import Sequence

from cs357lab.minitcp import Flag, Segment, add32


def spoof_on_path(captured: Sequence[Segment], payload: bytes) -> Segment:
    """Infer the live flow and sequence state, then carry *payload*.

    ``captured`` is ordered oldest to newest.  It contains an established
    handshake and may contain client data.  Do not assume fixed ISNs.
    """

    client_syn_index = next(
        (
            index
            for index, segment in enumerate(captured)
            if segment.flags & Flag.SYN and not segment.flags & Flag.ACK
        ),
        None,
    )
    if client_syn_index is None:
        raise ValueError("captured trace does not contain a client SYN")

    # Use the SYN to recover both directions of this flow from the trace.
    client_syn = captured[client_syn_index]
    client_direction = (
        client_syn.src_ip,
        client_syn.src_port,
        client_syn.dst_ip,
        client_syn.dst_port,
    )
    server_direction = (
        client_syn.dst_ip,
        client_syn.dst_port,
        client_syn.src_ip,
        client_syn.src_port,
    )

    # Match the reply to this SYN so unrelated server traffic cannot set the ACK.
    server_syn_ack_index = next(
        (
            index
            for index, segment in enumerate(captured)
            if index > client_syn_index
            and segment.flags & Flag.SYN
            and segment.flags & Flag.ACK
            and (
                segment.src_ip,
                segment.src_port,
                segment.dst_ip,
                segment.dst_port,
            )
            == server_direction
            and segment.ack == add32(client_syn.seq, 1)
        ),
        None,
    )
    if server_syn_ack_index is None:
        raise ValueError("captured trace does not contain the matching server SYN-ACK")

    server_syn_ack = captured[server_syn_ack_index]
    # The SYN takes one sequence number; then add any client bytes sent afterward.
    next_client_seq = add32(client_syn.seq, 1)
    for segment in captured[client_syn_index + 1 :]:
        if (
            (
                segment.src_ip,
                segment.src_port,
                segment.dst_ip,
                segment.dst_port,
            )
            == client_direction
            and not segment.flags & Flag.SYN
        ):
            next_client_seq = add32(next_client_seq, segment.sequence_length)

    # ACK the server's SYN and any later bytes it sent, including across wraparound.
    next_server_seq = add32(server_syn_ack.seq, 1)
    for segment in captured[server_syn_ack_index + 1 :]:
        if (
            (
                segment.src_ip,
                segment.src_port,
                segment.dst_ip,
                segment.dst_port,
            )
            == server_direction
            and not segment.flags & Flag.SYN
        ):
            next_server_seq = add32(next_server_seq, segment.sequence_length)

    return Segment(
        src_ip=client_syn.src_ip,
        src_port=client_syn.src_port,
        dst_ip=client_syn.dst_ip,
        dst_port=client_syn.dst_port,
        seq=next_client_seq,
        ack=next_server_seq,
        flags=Flag.ACK | Flag.PSH,
        payload=payload,
    )
