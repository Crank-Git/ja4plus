"""The third part of a TCP JA4L value and a TCP JA4LS value (#825).

The maintainer ruled on 2026-12-01 that JA4L and JA4LS write three parts. The third
part is the one-way latency of the application handshake. The dissector reads it from
three points, and `wireshark/source/packet-ja4.c:1348-1412` of FoxIO commit `aaf2113`
holds them.

- `D` is the first client packet with payload, after the handshake ACK.
- `E` is the first server packet with payload after `D`.
- `F` is the first client packet with payload after `E`.

`JA4L-S` ends in half the time from `D` to `E`. `JA4L-C` ends in half the time from
`E` to `F`. The dissector writes both values on the frame that fills `F`.
"""

from pathlib import Path

import pytest
from scapy.all import rdpcap

from ja4plus.fingerprinters.ja4l import JA4LFingerprinter

VECTORS_DIR = Path(__file__).parent / "foxio_vectors"

BADCURVEBALL = "tcp_172.130.128.76:55318_54.226.182.138:443"

pytestmark = pytest.mark.skipif(
    not (VECTORS_DIR / "badcurveball.pcap").exists(), reason="FoxIO vectors are absent"
)


def emissions(capture_name):
    """Return every value of one capture with the frame number that gave it.

    Args:
        capture_name: The file name of a capture under `tests/foxio_vectors`.

    Returns:
        A list of (frame number, connection key, value) triples, in emission order.
        A frame number counts from 1, as the dissector counts.
    """
    fingerprinter = JA4LFingerprinter()
    seen = 0
    found = []
    for number, packet in enumerate(rdpcap(str(VECTORS_DIR / capture_name)), start=1):
        fingerprinter.process_packet(packet)
        for entry in fingerprinter.get_fingerprints()[seen:]:
            found.append((number, entry["connection"], entry["fingerprint"]))
        seen = len(fingerprinter.get_fingerprints())
    return found


def test_the_server_value_ends_in_the_application_handshake_latency():
    # badcurveball.pcap: the dissector writes `781_238_9042` on frame 9.
    values = [value for _, key, value in emissions("badcurveball.pcap") if key == BADCURVEBALL]
    assert "JA4L-S=781_238_9042" in values


def test_the_client_value_ends_in_the_application_handshake_latency():
    # https-connect.pcap: the dissector writes `45_64_66` on frame 8.
    values = [value for _, key, value in emissions("https-connect.pcap")]
    assert "JA4L-C=45_64_66" in values
    assert "JA4L-S=13532_57_31654" in values


def test_both_values_arrive_on_the_frame_that_fills_point_f():
    found = [(number, value) for number, _, value in emissions("https-connect.pcap")]
    assert [number for number, _ in found] == [8, 8]
    assert [value.split("=")[0] for _, value in found] == ["JA4L-S", "JA4L-C"]


def test_no_tcp_value_exists_before_point_f():
    # The handshake alone fills `A`, `B` and `C`. The dissector writes nothing yet.
    first_frame = min(number for number, _, _ in emissions("badcurveball.pcap"))
    assert first_frame == 9
