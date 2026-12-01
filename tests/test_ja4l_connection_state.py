"""JA4L state tests for a connection that is reused, reordered or absent.

No FoxIO vector holds these packet orders. The tests state what the fingerprinter
reports when a capture holds them, because a wrong answer here reaches a caller as a
latency that no packet in the capture supports.

A TCP value appears on the packet that fills point `F`, which is the first client packet
with payload after the first server packet with payload. Each case that expects a value
therefore sends an application exchange after the handshake.
"""

from scapy.all import IP, Padding, Raw, TCP

from ja4plus.fingerprinters.ja4l import JA4LFingerprinter

CLIENT, SERVER = "1.1.1.1", "2.2.2.2"
CLIENT_PORT, SERVER_PORT = 50000, 443


def _client(flags, sequence, acknowledgement, when, payload=b""):
    """Build one packet the client sends."""
    packet = (
        IP(src=CLIENT, dst=SERVER, ttl=128)
        / TCP(sport=CLIENT_PORT, dport=SERVER_PORT, flags=flags, seq=sequence, ack=acknowledgement)
        / Raw(payload)
    )
    packet.time = when
    return packet


def _server(flags, sequence, acknowledgement, when, payload=b""):
    """Build one packet the server sends."""
    packet = (
        IP(src=SERVER, dst=CLIENT, ttl=64)
        / TCP(sport=SERVER_PORT, dport=CLIENT_PORT, flags=flags, seq=sequence, ack=acknowledgement)
        / Raw(payload)
    )
    packet.time = when
    return packet


def _values(packets):
    """Return the values one packet list leaves in the fingerprinter."""
    fingerprinter = JA4LFingerprinter()
    for packet in packets:
        fingerprinter.process_packet(packet)
    return [entry["fingerprint"] for entry in fingerprinter.get_fingerprints()]


def _handshake(start, client_sequence=0, server_sequence=0):
    """Build the three packets of one handshake.

    The SYN-ACK arrives 1 ms after the SYN, and the bare ACK arrives 1 ms after that.
    """
    return [
        _client("S", client_sequence, 0, start),
        _server("SA", server_sequence, client_sequence + 1, start + 0.001),
        _client("A", client_sequence + 1, server_sequence + 1, start + 0.002),
    ]


def _exchange(start, client_sequence=0, server_sequence=0):
    """Build the three application packets that fill points `D`, `E` and `F`.

    Point `D` arrives 3 ms after the SYN, point `E` 7 ms after it and point `F` 15 ms
    after it, so part c of the server value is 2000 and part c of the client value is
    4000.
    """
    client_next = client_sequence + 1
    server_next = server_sequence + 1
    return [
        _client("PA", client_next, server_next, start + 0.003, b"ab"),
        _server("PA", server_next, client_next + 2, start + 0.007, b"cd"),
        _client("PA", client_next + 2, server_next + 2, start + 0.015, b"ef"),
    ]


def test_a_second_connection_on_the_same_endpoints_gets_its_own_values():
    """A later connection reads no measurement point of the connection before it."""
    values = _values(
        _handshake(0.000)
        + _exchange(0.000)
        # The client opens a second connection with another initial sequence number,
        # five seconds later.
        + _handshake(5.000, 9000, 7000)
        + _exchange(5.000, 9000, 7000)
    )
    # The first data packet of each connection moves point `C` to +3 ms, and point `B`
    # is at +1 ms, so part b of the client value reads 1000. Part a of the server value
    # reads 500, and part c reads 2000.
    assert values == [
        "JA4L-S=500_64_2000",
        "JA4L-C=1000_128_4000",
        "JA4L-S=500_64_2000",
        "JA4L-C=1000_128_4000",
    ]


def test_a_reordered_capture_still_reports_the_server_value():
    """The fingerprinter reports the server value when the SYN-ACK reaches it first.

    A capture that merges two interfaces holds the packets of one connection out of
    order. The timestamps still state the order the network gave.
    """
    handshake = _handshake(0.000)
    values = _values([handshake[1], handshake[0], handshake[2]] + _exchange(0.000))
    assert "JA4L-S=500_64_2000" in values


def test_a_repeated_syn_that_carries_the_same_number_changes_nothing():
    """A retransmitted SYN keeps the measurement point of the first one."""
    handshake = _handshake(0.000)
    values = _values(
        [handshake[0], _client("S", 0, 0, 0.0005), handshake[1], handshake[2]] + _exchange(0.000)
    )
    assert values == ["JA4L-S=500_64_2000", "JA4L-C=1000_128_4000"]


def test_a_retransmitted_syn_ack_reports_no_second_server_value():
    """A retransmitted SYN-ACK reaches no new measurement point, so it gives no value.

    The first SYN-ACK sets point `B`. A later SYN-ACK finds point `B` already set and
    changes neither the point nor the TTL, so a second value would repeat the first one.
    The reference publishes one server value for one connection. `ssh2.pcapng` stream 15
    proves it: the expected-output file holds one server value, and #272 measured that
    this project produced it twice.
    """
    handshake = _handshake(0.000)
    values = _values(
        [handshake[0], handshake[1], _server("SA", 0, 1, 0.0015), handshake[2]] + _exchange(0.000)
    )
    assert values == ["JA4L-S=500_64_2000", "JA4L-C=1000_128_4000"]


def test_a_connection_of_100_bare_acks_stores_one_client_value():
    """The stored list holds one client value for one connection.

    A bare ACK carries the relative sequence number 1 and the relative acknowledgement
    number 1, so every one of the 100 ACKs moves point `C`. The value appears once, on
    the packet that fills point `F`, and it holds the last point `C` the connection set.
    """
    packets = [_client("S", 0, 0, 0.000), _server("SA", 0, 1, 0.001)]
    for index in range(100):
        packets.append(_client("A", 1, 1, 0.002 + index * 0.001))
    packets += _exchange(0.100)
    client_values = [value for value in _values(packets) if value.startswith("JA4L-C=")]
    # The first data packet arrives at 0.103 s and moves point `C` once more, because it
    # carries the relative numbers 1 and 1. Point `B` is at 0.001 s.
    assert client_values == ["JA4L-C=51000_128_4000"]


def test_a_capture_that_starts_after_the_handshake_reports_nothing():
    """The fingerprinter needs the SYN, so a capture without one gives no value."""
    assert (
        _values(
            [_client("A", 1, 1, 0.000)]
            + [
                _client("PA", 1, 1, 0.001, b"ab"),
                _server("PA", 1, 3, 0.002, b"cd"),
                _client("PA", 3, 3, 0.003, b"ef"),
            ]
        )
        == []
    )


def test_a_syn_with_no_syn_ack_reports_no_value():
    """A connection that never answers the SYN gives no value on either direction.

    The reference reads point `B` from the SYN-ACK. Point `B` ends the server value and
    starts the client value, so a connection without a SYN-ACK reaches neither one.
    `ssh2.pcapng` holds 11 such connections, and its expected-output file names none of
    them. Read #156 for the measurement.
    """
    assert _values([_client("S", 0, 0, 0.000), _client("S", 0, 0, 1.000)]) == []


def test_a_handshake_with_no_application_packet_reports_no_value():
    """A connection that stops after the handshake gives no value.

    The reference writes both values on the packet that fills point `F`. A capture that
    ends earlier holds no value, and the QUIC form holds the same rule.
    """
    assert _values(_handshake(0.000)) == []


def test_the_value_waits_for_the_packet_that_fills_point_f():
    """Points `D` and `E` alone give no value."""
    packets = _handshake(0.000) + _exchange(0.000)
    assert _values(packets[:-1]) == []
    assert len(_values(packets)) == 2


def test_a_second_application_packet_of_the_client_gives_no_second_value():
    """The packet that fills point `F` gives the values, and a later packet gives none."""
    packets = _handshake(0.000) + _exchange(0.000)
    packets.append(_client("PA", 5, 5, 0.020, b"gh"))
    assert len(_values(packets)) == 2


def test_a_server_packet_before_the_client_packet_does_not_fill_point_d():
    """Point `D` belongs to the client, so a server payload that leads it moves nothing."""
    packets = _handshake(0.000)
    packets.append(_server("PA", 1, 1, 0.003, b"hello"))
    packets += [
        _client("PA", 1, 6, 0.004, b"ab"),
        _server("PA", 6, 3, 0.008, b"cd"),
        _client("PA", 3, 8, 0.016, b"ef"),
    ]
    # Point `D` is at +4 ms and point `E` at +8 ms, so part c of the server value is 2000.
    assert _values(packets)[0] == "JA4L-S=500_64_2000"


def test_a_bare_ack_after_point_e_does_not_fill_point_f():
    """A client packet with no payload fills no point, so the later data packet does."""
    packets = _handshake(0.000) + _exchange(0.000)[:2]
    packets.append(_client("A", 3, 3, 0.010))
    assert _values(packets) == []
    packets.append(_client("PA", 3, 3, 0.015, b"ef"))
    assert len(_values(packets)) == 2


def test_the_link_layer_padding_of_a_short_frame_is_no_payload():
    """A bare ACK of a short frame carries padding, and the padding is no payload."""
    padded = _client("A", 1, 1, 0.002) / Padding(b"\x00" * 6)
    padded.time = 0.002
    packets = [_handshake(0.000)[0], _handshake(0.000)[1], padded]
    # With padding read as payload, this packet would fill point `D`, and the next two
    # packets would give a value one packet early.
    packets += [_server("PA", 1, 1, 0.007, b"cd"), _client("PA", 1, 3, 0.015, b"ef")]
    assert _values(packets) == []


def test_a_payload_packet_before_the_handshake_ack_fills_no_point():
    """The reference starts point `D` after the first bare ACK of the handshake."""
    packets = [
        _client("S", 0, 0, 0.000),
        _server("SA", 0, 1, 0.001),
        _client("PA", 1, 1, 0.003, b"ab"),
    ]
    packets += [_server("PA", 1, 3, 0.007, b"cd"), _client("PA", 3, 3, 0.015, b"ef")]
    # No bare ACK precedes the first payload. The reference reads point `C` from the
    # first bare ACK, so its points `D`, `E` and `F` never start.
    assert _values(packets) == []


def test_a_push_ack_with_no_payload_does_not_open_the_application_points():
    """The reference opens point `D` on a packet that carries the ACK flag alone."""
    packets = [_client("S", 0, 0, 0.000), _server("SA", 0, 1, 0.001)]
    packets += [_client("PA", 1, 1, 0.002)] + _exchange(0.000)
    assert _values(packets) == []


def test_the_congestion_bits_of_a_bare_ack_do_not_hide_the_ack():
    """The reference masks the ECE and CWR bits before it reads the flags."""
    for flags in ("AE", "AC", "AEC"):
        packets = [_client("S", 0, 0, 0.000), _server("SA", 0, 1, 0.001)]
        packets += [_client(flags, 1, 1, 0.002)] + _exchange(0.000)
        assert len(_values(packets)) == 2, flags


def test_a_fin_ack_with_no_payload_does_not_open_the_application_points():
    """The mask removes the congestion bits alone, so a FIN keeps the packet from the gate."""
    packets = [_client("S", 0, 0, 0.000), _server("SA", 0, 1, 0.001)]
    packets += [_client("FA", 1, 1, 0.002)] + _exchange(0.000)
    assert _values(packets) == []
