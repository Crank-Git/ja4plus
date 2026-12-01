"""The coalesced QUIC datagram the divergence register records under #613 and #826.

JA4L reads every long-header QUIC packet of a UDP datagram, in order. A server datagram
that coalesces an Initial packet and a Handshake packet therefore fills point `B` and
point `C`. RFC 9000 Section 12.2 permits that datagram. #613 ruled on 2026-08-15 that the
first packet alone counts, and #826 reversed that ruling on 2026-12-01, because the
dissector and the Zeek package agree on the client value of the two captures it affects.

**A ruling that lives only in a closed issue is a ruling the next reader reverses by
accident.** These cases hold the register row against the code it describes. A return to
the first-packet reading fails a case here, and so does a deletion of the row.
"""

from pathlib import Path
import json
import re

from scapy.all import IP, UDP, Raw

from ja4plus.fingerprinters.ja4l import JA4LFingerprinter
from ja4plus.utils.quic_utils import QUIC_HANDSHAKE, QUIC_INITIAL, long_header_packets

from tests.quic_builder import (
    client_initial,
    crypto_frame,
    handshake_packet,
    server_hello,
    server_initial,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

SPECIFICATION = REPO_ROOT / "docs" / "specs" / "spec.md"

PARSER = REPO_ROOT / "ja4plus" / "utils" / "quic_utils.py"

FINGERPRINTER = REPO_ROOT / "ja4plus" / "fingerprinters" / "ja4l.py"

VECTORS = REPO_ROOT / "tests" / "foxio_vectors"

# The heading of the register, and the line that closes it.
# `tests/test_ja4ssh_packet_selection_ruling.py` reads the same two markers.
REGISTER_HEADING = "### Divergence register"
REGISTER_END = "Verified against: https://github.com/Crank-Git/ja4plus-go"

REGISTER_SEPARATOR = re.compile(r"^\|[\s\-|]+\|$")

# The first cell of the row this issue writes.
RULING_ITEM = "The QUIC packets of one datagram that JA4L reads"

# The line of the parser that splits a datagram, and the text it holds.
SPLIT_LINE = 686
SPLIT_TEXT = "def long_header_packets(udp_payload: bytes) -> list[tuple[int, bytes]]:"

# The line of the fingerprinter that reads every packet of a datagram, and the text it holds.
READ_LINE = 608
READ_TEXT = "def _quic_ja4l(packet: Packet, conn: dict[str, Any], ttl: int, now: int) -> list[str]:"

# The addresses and the ports of the one QUIC connection the synthetic cases read.
CLIENT_IP = "192.168.1.50"
SERVER_IP = "10.0.0.1"
CLIENT_PORT = 50000
SERVER_PORT = 443

# The destination connection identifier of the client. `tests/quic_builder.py` derives the
# Initial secrets from it, so the server Initial packet decrypts only under this value.
# `tests/test_ja4l_quic_eviction_ruling.py` reads the same eight bytes.
CLIENT_DCID = bytes.fromhex("203f9e9f68698274")

# The server value the synthetic connection gives, at the timestamps below.
SERVER_VALUE = "JA4L-S=5000_64_quic"

# The client value a connection gives where two datagrams carry the two server packets.
CLIENT_VALUE = "JA4L-C=5000_64_quic"

# The client value a connection gives where one datagram carries both server packets. Point
# `C` then sits at the server datagram, 20 ms before the client Handshake packet.
COALESCED_CLIENT_VALUE = "JA4L-C=10000_64_quic"

# The capture time of each packet of the synthetic connection, in seconds.
CLIENT_INITIAL_MOMENT = 0.0
SERVER_MOMENT = 0.010
SERVER_HANDSHAKE_MOMENT = 0.020
CLIENT_HANDSHAKE_MOMENT = 0.030

# The frame of each capture that carries a coalesced server datagram, and the frame that
# holds the JA4L value the Wireshark dissector writes for it.
COALESCED_FRAMES = {"ssh2.pcapng": ("1042", "1046"), "tls3.pcapng": ("295", "297")}

# The per-packet value the Wireshark dissector writes on the frame that answers each
# coalesced datagram. `wireshark/source/packet-ja4.c:1408` reads every QUIC packet, and
# `ja4plus` writes the same value there since #826.
DISSECTOR_VALUES = {"ssh2.pcapng": "279_128_quic", "tls3.pcapng": "271_128_quic"}

# The stream of each capture that carries the coalesced server datagram, and the JA4L-S
# value the FoxIO Python implementation writes for it. That file holds no JA4L-C value
# for either stream, which is the reading this project already holds.
PYTHON_STREAMS = {"ssh2.pcapng": (33, "16192_57"), "tls3.pcapng": (25, "3583_57")}


def _register_row() -> str:
    """Return the register row that records the coalesced QUIC datagram.

    Returns:
        The whole text of the row.

    Raises:
        AssertionError: The page holds no register, or the register holds no such row.
    """
    page = SPECIFICATION.read_text(encoding="utf-8")
    assert REGISTER_HEADING in page, f"the specification holds no {REGISTER_HEADING!r}"
    section = page[page.index(REGISTER_HEADING) : page.index(REGISTER_END)]
    for line in section.splitlines():
        if not line.startswith("|") or REGISTER_SEPARATOR.match(line):
            continue
        if line.split("|")[1].strip() == RULING_ITEM:
            return line
    raise AssertionError(f"the divergence register holds no row named {RULING_ITEM!r}")


def _to_server(payload: bytes, moment: float) -> Raw:
    """Return one client packet that carries the payload at the moment.

    Args:
        payload: The bytes of the UDP payload.
        moment: The capture time, in seconds.

    Returns:
        The packet.
    """
    packet = (
        IP(src=CLIENT_IP, dst=SERVER_IP)
        / UDP(sport=CLIENT_PORT, dport=SERVER_PORT)
        / Raw(load=payload)
    )
    packet.time = moment
    return packet


def _from_server(payload: bytes, moment: float) -> Raw:
    """Return one server packet that carries the payload at the moment.

    Args:
        payload: The bytes of the UDP payload.
        moment: The capture time, in seconds.

    Returns:
        The packet.
    """
    packet = (
        IP(src=SERVER_IP, dst=CLIENT_IP)
        / UDP(sport=SERVER_PORT, dport=CLIENT_PORT)
        / Raw(load=payload)
    )
    packet.time = moment
    return packet


def _server_initial() -> bytes:
    """Return the UDP payload of one Initial packet that the server sends.

    The packet carries the ServerHello, so it completes point `B`.

    Returns:
        The bytes of the payload.
    """
    return server_initial(CLIENT_DCID, crypto_frame(0, server_hello()))


def _separate_connection(fingerprinter: JA4LFingerprinter) -> list[str | None]:
    """Return the value each packet gives where two datagrams carry the server packets.

    This connection is the control of `_coalesced_connection`. It carries the same four
    QUIC packets, and it puts the server Handshake packet in a datagram of its own.

    Args:
        fingerprinter: The fingerprinter that reads the packets.

    Returns:
        The four results, in packet order.
    """
    return [
        fingerprinter.process_packet(
            _to_server(client_initial(CLIENT_DCID), CLIENT_INITIAL_MOMENT)
        ),
        fingerprinter.process_packet(_from_server(_server_initial(), SERVER_MOMENT)),
        fingerprinter.process_packet(_from_server(handshake_packet(), SERVER_HANDSHAKE_MOMENT)),
        fingerprinter.process_packet(_to_server(handshake_packet(), CLIENT_HANDSHAKE_MOMENT)),
    ]


def test_the_register_holds_a_row_for_the_quic_packets_of_one_datagram() -> None:
    """The divergence register holds the row that records the coalesced datagram."""
    assert RULING_ITEM in _register_row()


def test_the_register_names_the_two_lines_that_read_every_packet() -> None:
    """The row names the line of the parser and the line of the fingerprinter."""
    row = _register_row()
    absent = [
        citation
        for citation in (
            "`ja4plus/utils/quic_utils.py:686`",
            "`ja4plus/fingerprinters/ja4l.py:608`",
        )
        if citation not in row
    ]
    assert absent == [], f"the row names none of these lines: {absent}"


def test_the_register_names_the_three_foxio_references_that_split() -> None:
    """The row names the line of each FoxIO implementation that reads a packet type."""
    row = _register_row()
    absent = [
        citation
        for citation in (
            "`python/ja4.py:403-404`",
            "`rust/ja4/src/time/udp.rs:278`",
            "`wireshark/source/packet-ja4.c:1408`",
        )
        if citation not in row
    ]
    assert absent == [], f"the row names none of these references: {absent}"


def test_the_register_names_the_two_frames_that_carry_a_coalesced_datagram() -> None:
    """The row names each frame of the split, and the value the dissector writes.

    The check reads the frame numbers as well as the values. A check of the values alone
    passes where the row names the wrong frame, and the self-review of #613 measured
    that shape.
    """
    row = _register_row()
    expected = []
    for capture, (coalesced, answer) in COALESCED_FRAMES.items():
        expected.append(f"frame {coalesced}")
        expected.append(f"frame {answer}")
        expected.append(f"`{DISSECTOR_VALUES[capture]}` on frame {answer}")
    absent = [statement for statement in expected if statement not in row]
    assert absent == [], f"the row states none of these: {absent}"


def test_the_register_names_the_records_that_hold_the_ruling() -> None:
    """The row names both issues of the ruling and the two issues of the port."""
    row = _register_row()
    absent = [
        citation
        for citation in ("#613", "#826", "`Crank-Git/ja4plus-go#449`", "`Crank-Git/ja4plus-go#927`")
        if citation not in row
    ]
    assert absent == [], f"the row names none of these records: {absent}"


def test_the_register_row_reads_parity_rule_one() -> None:
    """The row states rule 1, because FoxIO governs the behavior of a fingerprinter."""
    assert _register_row().split("|")[4].strip() == "1"


def test_the_register_row_states_that_the_port_must_follow() -> None:
    """The row records a divergence from the port, and it states that the port follows."""
    row = _register_row()
    assert "this row records a divergence from the port, and the port must follow" in row


def test_the_register_row_states_that_the_ruling_is_reversible() -> None:
    """The row states that a return to the first-packet reading changes both repositories."""
    assert "The ruling is reversible" in _register_row()


def test_the_parser_splits_a_datagram_at_the_cited_line() -> None:
    """The line the row names holds the function that splits a datagram."""
    lines = PARSER.read_text(encoding="utf-8").splitlines()
    assert lines[SPLIT_LINE - 1].strip() == SPLIT_TEXT


def test_the_fingerprinter_reads_every_packet_at_the_cited_line() -> None:
    """The line the row names holds the function that reads every packet of a datagram."""
    lines = FINGERPRINTER.read_text(encoding="utf-8").splitlines()
    assert lines[READ_LINE - 1].strip() == READ_TEXT


def test_the_parser_returns_both_packets_of_a_coalesced_datagram() -> None:
    """A datagram of an Initial packet and a Handshake packet reports both types, in order."""
    initial = _server_initial()
    handshake = handshake_packet()
    packets = long_header_packets(initial + handshake)
    assert [packet_type for packet_type, _ in packets] == [QUIC_INITIAL, QUIC_HANDSHAKE]
    assert [packet for _, packet in packets] == [initial, handshake]


def test_the_parser_stops_at_a_datagram_that_starts_with_no_long_header() -> None:
    """A short-header packet and a truncated header give an empty list."""
    assert long_header_packets(b"\x40" + b"\x00" * 20) == []
    assert long_header_packets(b"") == []


def test_a_coalesced_server_datagram_fills_point_b_and_point_c() -> None:
    """The coalesced datagram fills both points, so the client Handshake packet gives both values."""
    fingerprinter = JA4LFingerprinter()
    results = [
        fingerprinter.process_packet(
            _to_server(client_initial(CLIENT_DCID), CLIENT_INITIAL_MOMENT)
        ),
        fingerprinter.process_packet(
            _from_server(_server_initial() + handshake_packet(), SERVER_MOMENT)
        ),
        fingerprinter.process_packet(_to_server(handshake_packet(), CLIENT_HANDSHAKE_MOMENT)),
    ]
    assert results == [None, None, SERVER_VALUE]
    assert fingerprinter.last_extra_fingerprints == [COALESCED_CLIENT_VALUE]


def test_two_server_datagrams_fill_point_c_at_the_second_one() -> None:
    """A server Handshake packet in a datagram of its own gives the same client value."""
    fingerprinter = JA4LFingerprinter()
    results = _separate_connection(fingerprinter)
    assert results[3] == SERVER_VALUE
    assert fingerprinter.last_extra_fingerprints == [CLIENT_VALUE]


def test_the_dissector_writes_a_value_on_the_frame_that_answers_each_datagram() -> None:
    """The per-packet vector set holds the value the reading of every packet gives."""
    for capture, value in DISSECTOR_VALUES.items():
        path = VECTORS / "wireshark_expected" / f"{capture}.json"
        records = json.loads(path.read_text(encoding="utf-8"))
        held = {
            layers["frame.number"][0]: layers.get("ja4.ja4l", [None])[0]
            for layers in (record["_source"]["layers"] for record in records)
        }
        coalesced, answer = COALESCED_FRAMES[capture]
        assert held.get(coalesced) is None, f"{capture} frame {coalesced} holds a JA4L value"
        assert held.get(answer) == value


def test_the_foxio_python_file_holds_no_client_value_for_either_stream() -> None:
    """The FoxIO Python implementation writes the server value alone on both streams.

    That file is a record of the pin `16b96d95`, so it decides nothing since #814.
    """
    for capture, (stream, server_value) in PYTHON_STREAMS.items():
        records = json.loads((VECTORS / f"{capture}.json").read_text(encoding="utf-8"))
        held = [record for record in records if record.get("stream") == stream]
        assert len(held) == 1, f"{capture} holds {len(held)} entries for stream {stream}"
        assert held[0].get("JA4L-S") == server_value
        assert "JA4L-C" not in held[0]
