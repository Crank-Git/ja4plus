"""JA4L point `C` is the first bare ACK of the handshake, as the dissector sets it.

The dissector sets point `C` once, on the first packet that carries only the ACK flag,
holds no payload, and carries the relative sequence number 1 and the relative
acknowledgement number 1. `wireshark/source/packet-ja4.c:1322-1336` of FoxIO commit
`aaf2113` holds the code. The Zeek package agrees, at
`zeek/scripts/fingerprints/ja4l/main.zeek:116-138`. #826 records the ruling of 2026-12-01.

The older reading moved point `C` to every later packet with the same two relative numbers
that held no complete HTTP request. That packet is the first payload packet, so the point
landed on the ClientHello or on the SSH banner.
"""

from pathlib import Path

import pytest
from scapy.all import IP, Raw, TCP, rdpcap

from ja4plus.fingerprinters.ja4l import JA4LFingerprinter

VECTORS_DIR = Path(__file__).parent / "foxio_vectors"

CLIENT, SERVER = "1.1.1.1", "2.2.2.2"
CLIENT_PORT, SERVER_PORT = 50000, 80

# The bare ACK arrives 1 ms after the SYN-ACK, so point `C` there gives 500 us. The client
# sends the packet at point `F` 50 ms after the server answer, so part c reads 25000 us.
BARE_ACK_VALUE = "JA4L-C=500_128_25000"

# One payload packet of each kind the older reading treated differently.
PAYLOADS = {
    "a complete HTTP request": b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
    "a partial HTTP request": b"GET / HTTP/1.1\r\nAccept: */*\r\n",
    "a TLS record": b"\x16\x03\x01\x00\x05hello",
    "an SSH banner": b"SSH-2.0-OpenSSH_9.6\r\n",
}


def _packet(source, flags, sequence, acknowledgement, when, payload=b""):
    """Build one packet that the client or the server sends."""
    from_client = source == CLIENT
    packet = (
        IP(src=source, dst=SERVER if from_client else CLIENT, ttl=128 if from_client else 64)
        / TCP(
            sport=CLIENT_PORT if from_client else SERVER_PORT,
            dport=SERVER_PORT if from_client else CLIENT_PORT,
            flags=flags,
            seq=sequence,
            ack=acknowledgement,
        )
        / Raw(payload)
    )
    packet.time = when
    return packet


def _client_values(payload, extra_ack=False):
    """Return the `JA4L-C` values of one connection whose first payload packet is `payload`.

    Args:
        payload: The bytes of the first client payload packet.
        extra_ack: True to send a second bare ACK at 20 ms, before that packet.

    Returns:
        The client values in report order.
    """
    packets = [
        _packet(CLIENT, "S", 0, 0, 0.000),
        _packet(SERVER, "SA", 0, 1, 0.001),
        _packet(CLIENT, "A", 1, 1, 0.002),
    ]
    if extra_ack:
        packets.append(_packet(CLIENT, "A", 1, 1, 0.020))
    packets += [
        _packet(CLIENT, "PA", 1, 1, 0.051, payload),
        _packet(SERVER, "PA", 1, 1 + len(payload), 0.100, b"answer"),
        _packet(CLIENT, "PA", 1 + len(payload), 7, 0.150, b"more"),
    ]
    fingerprinter = JA4LFingerprinter()
    for packet in packets:
        fingerprinter.process_packet(packet)
    return [
        entry["fingerprint"]
        for entry in fingerprinter.get_fingerprints()
        if entry["fingerprint"].startswith("JA4L-C=")
    ]


@pytest.mark.parametrize("payload", PAYLOADS.values(), ids=PAYLOADS.keys())
def test_a_payload_packet_leaves_point_c_on_the_bare_ack(payload):
    """No payload packet at relative numbers 1 and 1 moves point `C`."""
    assert _client_values(payload) == [BARE_ACK_VALUE]


def test_a_second_bare_ack_leaves_point_c_on_the_first_one():
    """A later bare ACK at relative numbers 1 and 1 does not move point `C`."""
    assert _client_values(PAYLOADS["a TLS record"], extra_ack=True) == [BARE_ACK_VALUE]


@pytest.mark.skipif(not (VECTORS_DIR / "ssh-r.pcap").exists(), reason="FoxIO vectors are absent")
def test_the_ssh_r_client_value_ends_at_the_bare_ack_and_not_at_the_banner():
    """ssh-r.pcap stream 0 gives `94_128_5421`, the dissector value on frame 7."""
    fingerprinter = JA4LFingerprinter()
    for packet in rdpcap(str(VECTORS_DIR / "ssh-r.pcap")):
        fingerprinter.process_packet(packet)
    produced = [
        entry["fingerprint"]
        for entry in fingerprinter.get_fingerprints()
        if entry["fingerprint"].startswith("JA4L-C=")
    ]
    assert "JA4L-C=94_128_5421" in produced
