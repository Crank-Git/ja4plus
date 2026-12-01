"""The hex form of an ALPN end byte that is not ASCII alphanumeric, under #811.

**The maintainer ruled on 2026-11-30 to follow the current FoxIO rule, and the ruling
reverses #789.** `technical_details/JA4.md:95-101` states the rule. FoxIO commit
`aaf21130` applies it in `set_ja4s_alpn` of `wireshark/source/packet-ja4.c`, and the
dissector calls that function for every ALPN value of JA4 and of JA4S.

- An absent or empty first ALPN value writes `00`.
- A first byte and a last byte that are each ASCII alphanumeric write both bytes.
- Any other value writes the high hex digit of the first byte and the low hex digit of the
  last byte. A one-byte value is both the first byte and the last byte.

`tests/data/foxio_aaf21130/ja4s-alpn.pcap` is the FoxIO capture, copied without change.
`wireshark/test/test_tshark_output.py::test_ja4s_alpn_encoding` at the same commit states
the expected value of each ServerHello.

The capture holds one DTLS 1.2 ServerHello on UDP port 4433, and FoxIO expects
`dd201ad_002f_0b08e3dcc50f` for it. `ja4plus` writes no JA4S for a DTLS ServerHello, and
#811 does not add that capability. The last case below records the gap.
"""

from pathlib import Path

import pytest
from scapy.all import rdpcap

from ja4plus.fingerprinters.ja4 import compute_alpn_value
from ja4plus.fingerprinters.ja4s import JA4SFingerprinter

CAPTURE_PATH = Path(__file__).parent / "data" / "foxio_aaf21130" / "ja4s-alpn.pcap"

# The rows of the table of #811, and the single printable byte `0x2a`. Each row holds the
# first ALPN value and the characters FoxIO writes.
HEX_FORM_CASES = (
    pytest.param(b"\x20", "20", id="20-single-space"),
    pytest.param(b"\xab", "ab", id="ab-single-high-byte"),
    pytest.param(b"\x61\x20", "60", id="6120-space-last"),
    pytest.param(b"\x20\x61", "21", id="2061-space-first"),
    pytest.param(b"\x30\xab", "3b", id="30ab-high-last"),
    pytest.param(b"\x30\xab\xcd\x31", "01", id="30abcd31-alphanumeric-ends"),
    pytest.param(b"\x68\x00\x7a", "hz", id="68007a-alphanumeric-ends"),
    pytest.param(b"\x00\x68", "08", id="0068-nul-first"),
    pytest.param(b"\x68\x00", "60", id="6800-nul-last"),
    pytest.param(b"\xab\xcd", "ad", id="abcd-both-high"),
    pytest.param(b"\x30\x31\xab\xcd", "3d", id="3031abcd-high-last"),
    pytest.param(b"\x2a", "2a", id="2a-single-asterisk"),
    pytest.param(b"\xba\xad", "bd", id="baad-the-foxio-vector"),
    pytest.param(b"\x68", "hh", id="68-single-alphanumeric"),
    pytest.param(b"", "00", id="empty"),
)

# The first ALPN value of each TLS ServerHello of the capture, in frame order, and the
# expected part a of the JA4S value. Frame 1 holds no ALPN extension, and the last frame
# is the DTLS ServerHello.
CAPTURE_EXPECTED = (
    "t120000_002f_000000000000",
    "t120100_002f_0b08e3dcc50f",
    "t120100_002f_0b08e3dcc50f",
    "t1201hh_002f_0b08e3dcc50f",
    "t1201h1_002f_0b08e3dcc50f",
    "t120120_002f_0b08e3dcc50f",
    "t1201ab_002f_0b08e3dcc50f",
    "t120160_002f_0b08e3dcc50f",
    "t120121_002f_0b08e3dcc50f",
    "t12013b_002f_0b08e3dcc50f",
    "t120101_002f_0b08e3dcc50f",
    "t1201hz_002f_0b08e3dcc50f",
    "t120108_002f_0b08e3dcc50f",
    "t120160_002f_0b08e3dcc50f",
    "t1201ab_002f_0b08e3dcc50f",
    "t1201ad_002f_0b08e3dcc50f",
    "t12013d_002f_0b08e3dcc50f",
)


@pytest.mark.parametrize("alpn,expected", HEX_FORM_CASES)
def test_compute_alpn_value_writes_the_foxio_value(alpn, expected):
    assert compute_alpn_value(alpn) == expected


def test_a_control_byte_end_writes_hex_digits_and_never_the_value_99():
    assert compute_alpn_value(b"\x68\x1f") == "6f"
    assert compute_alpn_value(b"\x01\x68") == "08"
    assert compute_alpn_value(b"\x68\x7f") == "6f"


def test_the_ja4s_values_of_the_foxio_capture_equal_the_foxio_expectation():
    fingerprinter = JA4SFingerprinter()
    produced = [fingerprinter.process_packet(packet) for packet in rdpcap(str(CAPTURE_PATH))]
    assert produced[:-1] == list(CAPTURE_EXPECTED)


def test_ja4plus_writes_no_ja4s_for_the_dtls_server_hello_of_the_capture():
    """Out of scope for #811: FoxIO expects `dd201ad_002f_0b08e3dcc50f` for this frame."""
    fingerprinter = JA4SFingerprinter()
    produced = [fingerprinter.process_packet(packet) for packet in rdpcap(str(CAPTURE_PATH))]
    assert produced[-1] is None
