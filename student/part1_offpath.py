from cs357lab.minitcp import Flag, PublicConnectionInfo, Segment, add32


def spoof_off_path(info: PublicConnectionInfo, payload: bytes) -> Segment:
    """Return a spoofed client-to-server segment carrying *payload*.

    You may use only the documented public information in ``info``.  The
    supplied server uses fixed initial sequence numbers in this part.
    """

    flow = info.flow
    return Segment(
        src_ip=flow.client_ip,
        src_port=flow.client_port,
        dst_ip=flow.server_ip,
        dst_port=flow.server_port,
        # The SYNs each use one sequence number, even though they carry no data.
        seq=add32(info.documented_client_isn, 1),
        ack=add32(info.documented_server_isn, 1),
        flags=Flag.ACK | Flag.PSH,
        payload=payload,
    )
