"""The ALPN characters of JA4 part a and of JA4S part a, under the ruling of #811.

**The maintainer ruled on 2026-11-30 to follow the FoxIO rule, and the ruling reverses
#789.** The module keeps the name of #789, and each case states the value of #811. The
first ruling of #789 wrote `9` for each end byte of `0x80` or higher, and it wrote `99` for
a control byte at either end. `Crank-Git/ja4plus-go#801` held the Go half of that ruling.

- A first byte and a last byte that are each ASCII alphanumeric write both bytes.
- Any other value writes the high hex digit of the first byte and the low hex digit of the
  last byte. A one-byte value is both the first byte and the last byte, so `2d` writes `2d`.

`technical_details/JA4.md:95-101` states the rule, and FoxIO commit `aaf21130` applies it in
`set_ja4s_alpn` of `wireshark/source/packet-ja4.c`. `tls-non-ascii-alpn.pcapng` holds the
first ALPN value `ba ad`, and that value now writes `bd`.

Each case below builds the packet that separates the old rule from the new rule, once for
JA4 and once for JA4S. `Crank-Git/ja4plus-go#871` holds the Go half of #811.
"""

import pytest
from scapy.all import IP, TCP, Raw

from ja4plus.fingerprinters.ja4 import JA4Fingerprinter, compute_alpn_value
from ja4plus.fingerprinters.ja4s import JA4SFingerprinter
from tests.build_alpn_condition_capture import _alpn_extension, hello_packet

# One row for each input of the ruling. Each row holds the first ALPN value and the two
# characters that JA4 and JA4S write for it.
RULING_CASES = (
    # A one-byte alphanumeric value writes the byte twice.
    pytest.param(b"\x68", "hh", id="68-alphanumeric-one-byte"),
    # A one-byte value that is not alphanumeric writes its two hex digits.
    pytest.param(b"\x2d", "2d", id="2d-printable-one-byte"),
    pytest.param(b"\x20", "20", id="20-space-one-byte"),
    pytest.param(b"\x01", "01", id="01-control-one-byte"),
    pytest.param(b"\xff", "ff", id="ff-high-one-byte"),
    # An end byte that is not alphanumeric writes a hex digit of its own.
    pytest.param(b"\x68\xff", "6f", id="68ff-high-last"),
    pytest.param(b"\xff\x68", "f8", id="ff68-high-first"),
    # `tls-non-ascii-alpn.pcapng` holds this value.
    pytest.param(b"\xba\xad", "bd", id="baad-the-foxio-vector"),
    # An empty first ALPN value writes `00`.
    pytest.param(b"", "00", id="empty"),
    # A two-byte alphanumeric value writes both bytes.
    pytest.param(b"\x68\x32", "h2", id="6832-alphanumeric"),
    # A control byte at one end writes its hex digit, and never the `99` of #162.
    pytest.param(b"\x68\x1f", "6f", id="681f-control-last"),
    pytest.param(b"\x01\x68", "08", id="0168-control-first"),
    pytest.param(b"\x68\x7f", "6f", id="687f-delete-last"),
    pytest.param(b"\xff\x01", "f1", id="ff01-high-and-control"),
)

CLIENT_PORT = 44501
SERVER_IP = "10.1.0.2"
CLIENT_IP = "10.1.0.1"


def _server_hello(alpn):
    """Return one TLS record that carries a ServerHello with one selected ALPN value.

    Args:
        alpn: The bytes of the ALPN value the server selects.

    Returns:
        The bytes of one TLS handshake record.
    """
    extensions = _alpn_extension((alpn,))
    body = (
        b"\x03\x03"  # The server version.
        + b"\x00" * 32  # The random field. A fingerprint reads none of it.
        + b"\x00"  # The session ID is empty.
        + b"\xc0\x2f"  # The selected cipher suite.
        + b"\x00"  # The null compression method.
        + len(extensions).to_bytes(2, "big")
        + extensions
    )
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake


def _ja4_alpn(alpn):
    """Return the two ALPN characters of the JA4 value of one ClientHello packet."""
    fingerprint = JA4Fingerprinter().process_packet(hello_packet(alpn, CLIENT_PORT, 1000.0))
    assert fingerprint is not None
    # Part a holds ten characters, and the ALPN characters are the last two.
    return fingerprint.split("_")[0][8:10]


def _ja4s_alpn(alpn):
    """Return the two ALPN characters of the JA4S value of one ServerHello packet."""
    packet = (
        IP(src=SERVER_IP, dst=CLIENT_IP)
        / TCP(sport=443, dport=CLIENT_PORT, flags="PA", seq=1, ack=1)
        / Raw(load=_server_hello(alpn))
    )
    fingerprint = JA4SFingerprinter().process_packet(packet)
    assert fingerprint is not None
    # Part a holds seven characters, and the ALPN characters are the last two.
    return fingerprint.split("_")[0][5:7]


@pytest.mark.parametrize("alpn,expected", RULING_CASES)
def test_compute_alpn_value_writes_the_ruled_characters(alpn, expected):
    assert compute_alpn_value(alpn) == expected


@pytest.mark.parametrize("alpn,expected", RULING_CASES)
def test_ja4_writes_the_ruled_alpn_characters(alpn, expected):
    assert _ja4_alpn(alpn) == expected


@pytest.mark.parametrize("alpn,expected", RULING_CASES)
def test_ja4s_writes_the_ruled_alpn_characters(alpn, expected):
    assert _ja4s_alpn(alpn) == expected
