"""The QUIC guards of JA4L read the order of the packets of one connection.

A mutation sweep of `ja4plus/fingerprinters/ja4l.py` named survivors in the guards that
decide which packet fills point `B` and point `D`. Each case here builds one packet order
that separates a guard from its mutant. #826 holds the sweep.
"""

from scapy.all import IP, UDP, Raw

from ja4plus.fingerprinters.ja4l import JA4LFingerprinter
from tests.quic_builder import (
    client_initial,
    crypto_frame,
    handshake_packet,
    server_hello,
    server_initial,
)

CLIENT_DCID = bytes.fromhex("203f9e9f68698274")


def _datagram(payload, moment, to_server):
    """Build one datagram of the connection at the capture time `moment`."""
    ends = ("192.168.1.50", 50000, "10.0.0.1", 443)
    source, source_port, target, target_port = ends if to_server else ends[2:] + ends[:2]
    packet = (
        IP(src=source, dst=target) / UDP(sport=source_port, dport=target_port) / Raw(load=payload)
    )
    packet.time = moment
    return packet


def _server_initial():
    """Return one server Initial packet that completes the ServerHello."""
    return server_initial(CLIENT_DCID, crypto_frame(0, server_hello()))


def _run(steps):
    """Feed the steps to one fingerprinter and return the stored values in order."""
    fingerprinter = JA4LFingerprinter()
    for payload, moment, to_server in steps:
        fingerprinter.process_packet(_datagram(payload, moment, to_server))
    return [entry["fingerprint"] for entry in fingerprinter.get_fingerprints()]


def test_a_client_handshake_packet_without_a_server_handshake_packet_gives_no_value():
    """Point `D` needs point `C`, so a client Handshake packet alone fills nothing."""
    steps = [
        (client_initial(CLIENT_DCID), 0.000, True),
        (_server_initial(), 0.010, False),
        (handshake_packet(), 0.030, True),
    ]
    assert _run(steps) == []


def test_a_second_client_handshake_packet_gives_no_second_value():
    """Point `D` is set once, so a later client Handshake packet repeats no value."""
    steps = [
        (client_initial(CLIENT_DCID), 0.000, True),
        (_server_initial(), 0.010, False),
        (handshake_packet(), 0.020, False),
        (handshake_packet(), 0.030, True),
        (handshake_packet(), 0.040, True),
    ]
    assert _run(steps) == ["JA4L-S=5000_64_quic", "JA4L-C=5000_64_quic"]


def test_a_second_server_initial_packet_leaves_point_b_where_it_stood():
    """Point `B` is set once, so a later server Initial packet moves no value."""
    steps = [
        (client_initial(CLIENT_DCID), 0.000, True),
        (_server_initial(), 0.010, False),
        (_server_initial(), 0.015, False),
        (handshake_packet(), 0.020, False),
        (handshake_packet(), 0.030, True),
    ]
    assert _run(steps) == ["JA4L-S=5000_64_quic", "JA4L-C=5000_64_quic"]
