"""The condition that makes the JA4 ALPN value write the hex form.

#127 settled the value. #141 settles the condition, and it settles it by measurement.
`tests/build_alpn_condition_capture.py` builds `alpn-condition.pcap`, and both FoxIO
implementations at the commit `27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8` ran against
it. `docs/implementation_notes.md` holds the commands and the full table.

The measurement settles one rule: a printable ASCII byte reaches the value without a
change, and the alphanumeric test the FoxIO prose states is not the condition. Both
FoxIO implementations agree on every input whose first byte and last byte fall inside
`0x20-0x7E`, and they agree on an input whose two bytes fall outside ASCII.

The measurement settles no rule outside that range. The FoxIO Rust implementation reads
a control byte as the tshark escape text, so it reads `h\\x1f` as five characters and
writes `hf`. The FoxIO Python implementation reads the byte. The two also disagree on a
byte above `0x7E` and on a one-byte value.

#162 records the user ruling of 2026-08-07: the values outside the range stay as they
are. The capture now carries the disputed inputs as well as the agreed ones, so the
divergence is a comparison that runs. `STREAMS` holds the measured value of both FoxIO
implementations and the produced value, one row per stream. The tests below compare all
three against the capture and against the expected-output file.

#789 records the maintainer ruling of 2026-10-01 UTC, and it reverses #162 for a byte of
`0x80` or higher. Each such end byte writes `9`, so streams 2 and 3 now write the FoxIO Rust
value. The expected-output file holds the FoxIO Python value at `27f0cbf9`, so both streams
still differ from it, and the register holds them under #789. `Crank-Git/ja4plus-go#801`
holds the Go half. A control byte keeps the `99` of #162.

#811 records the maintainer ruling of 2026-11-30, and it reverses #789 and #162. The ruling
follows the FoxIO rule of `technical_details/JA4.md:95-101`. If either end byte is not ASCII
alphanumeric, the value writes the high hex digit of the first byte and the low hex digit of
the last byte. Every stream of `alpn-condition.pcap` except stream 6 now writes that hex
form, so each one differs from the expected-output file, and the register holds them under
#811. Stream 6 holds one alphanumeric byte, which still writes `hh` under #162.
"""

import json
from pathlib import Path
from typing import NamedTuple, Optional

import pytest

from ja4plus.fingerprinters.ja4 import compute_alpn_value
from tests.foxio_deviations import load_register, value_key

VECTORS_DIR = Path(__file__).parent / "foxio_vectors"
CAPTURE_PATH = VECTORS_DIR / "alpn-condition.pcap"
EXPECTED_PATH = VECTORS_DIR / "alpn-condition.pcap.json"

# The issue that records each ruling, and the first client port of the capture. #162
# records the one-byte alphanumeric value. #811 records the hex form of every other value,
# and it reverses #789 and #162 for those values.
DECISION_ISSUE = 162
HEX_FORM_ISSUE = 811
FIRST_CLIENT_PORT = 44401

# Every method of the expected-output file that carries the ALPN characters.
ALPN_METHODS = ("JA4", "JA4_o", "JA4_r", "JA4_ro")


class Stream(NamedTuple):
    """One stream of `alpn-condition.pcap`, and the three values measured on it.

    Attributes:
        alpn: The first ALPN value the client hello of the stream carries.
        foxio_python: The ALPN characters the FoxIO Python implementation writes.
        foxio_rust: The ALPN characters the FoxIO Rust implementation writes, or None
            when it writes no value at all.
        produced: The ALPN characters `ja4plus` writes.
        issue: The issue that records the register entries of the stream, or None when
            the produced value matches the expected-output file.
    """

    alpn: bytes
    foxio_python: str
    foxio_rust: Optional[str]
    produced: str
    issue: Optional[int]

    @property
    def disputed(self):
        """True when the produced value matches neither FoxIO implementation."""
        return self.produced not in (self.foxio_python, self.foxio_rust)

    @property
    def departs(self):
        """True when the produced value differs from the expected-output file.

        The expected-output file holds the FoxIO Python value, so each such stream needs a
        register entry.
        """
        return self.produced != self.foxio_python


# The streams of `alpn-condition.pcap`, in wire order. The foxio_python and foxio_rust
# values come from the two tables of `docs/implementation_notes.md`. Nothing here derives
# them. The ruling of #811 moved the produced value of streams 0 to 5 to the FoxIO hex
# form, which the FoxIO dissector writes at `aaf21130`.
STREAMS = (
    Stream(b"h\x20", "h ", "h ", "60", HEX_FORM_ISSUE),
    Stream(b"\x20h", " h", " h", "28", HEX_FORM_ISSUE),
    Stream(b"h\xab", "h�", "h9", "6b", HEX_FORM_ISSUE),
    Stream(b"\xabh", "99", "9h", "a8", HEX_FORM_ISSUE),
    Stream(b"h\x1f", "h\x1f", "hf", "6f", HEX_FORM_ISSUE),
    Stream(b"h\x0a", "h\n", None, "6a", HEX_FORM_ISSUE),
    Stream(b"h", "h", "h0", "hh", DECISION_ISSUE),
)

DISPUTED_STREAMS = tuple(index for index, stream in enumerate(STREAMS) if stream.disputed)

DEPARTING_STREAMS = tuple(index for index, stream in enumerate(STREAMS) if stream.departs)

# The streams whose produced value follows the ruling of #811.
HEX_FORM_STREAMS = tuple(
    index for index, stream in enumerate(STREAMS) if stream.issue == HEX_FORM_ISSUE
)


def _stream_id(index):
    """Return the parameter identifier of one stream, which names its ALPN value."""
    return "stream{}-{}".format(index, STREAMS[index].alpn.hex())


def alpn_characters(fingerprint):
    """Return the ALPN characters of one JA4 value or one JA4 raw value.

    The characters sit between the eight-character prefix and the first underscore. This
    function reads the field by position, not by length, because the FoxIO Python
    implementation writes one character for a one-byte ALPN value.

    Args:
        fingerprint: One JA4, JA4_r, JA4_o or JA4_ro value.

    Returns:
        The ALPN characters, as a string.
    """
    return fingerprint.split("_")[0][8:]


def load_expected():
    """Return the expected records of `alpn-condition.pcap`, in stream order."""
    with open(EXPECTED_PATH) as handle:
        return sorted(json.load(handle), key=lambda entry: entry["stream"])


def produced_ja4_values():
    """Return the JA4 value `ja4plus` produces for each stream, in wire order."""
    from scapy.all import rdpcap

    from ja4plus.fingerprinters.ja4 import JA4Fingerprinter

    fingerprinter = JA4Fingerprinter()
    produced = []
    for packet in rdpcap(str(CAPTURE_PATH)):
        fingerprint = fingerprinter.process_packet(packet)
        if fingerprint:
            produced.append(fingerprint)
    return produced


@pytest.mark.parametrize(
    "alpn_bytes,expected",
    [
        # The FoxIO prose writes `60` and `28` for these two inputs, and #811 follows it.
        # Both FoxIO implementations wrote `h ` and ` h` at `27f0cbf9`.
        (b"h\x20", "60"),
        (b"\x20h", "28"),
        # Only the first byte and the last byte reach the value, and both are alphanumeric.
        (b"h\x20\x20\x32", "h2"),
        # `tls-non-ascii-alpn.pcapng` holds this input. Both FoxIO implementations wrote
        # `99` at `27f0cbf9`, and the FoxIO rule writes `bd`.
        (b"\xba\xad", "bd"),
        # The two ends of the printable range. A punctuation byte is not alphanumeric.
        (b"h\x21", "61"),
        (b"h\x7e", "6e"),
    ],
)
def test_an_end_byte_that_is_not_alphanumeric_writes_the_hex_form(alpn_bytes, expected):
    assert compute_alpn_value(alpn_bytes) == expected


@pytest.mark.parametrize(
    "alpn_bytes,expected",
    [
        (b"h\x00", "60"),  # FoxIO Python wrote `h`. FoxIO Rust wrote `h0`.
        (b"h\x01", "61"),  # FoxIO Python wrote `h\x01`. FoxIO Rust wrote `h1`.
        (b"h\x09", "69"),  # Both FoxIO sources wrote a tab.
        (b"h\x0a", "6a"),  # FoxIO Python wrote `h\n`. FoxIO Rust wrote no value.
        (b"h\x1f", "6f"),  # FoxIO Python wrote `h\x1f`. FoxIO Rust wrote `hf`.
        (b"h\x7f", "6f"),  # FoxIO Python wrote `h\x7f`. FoxIO Rust wrote `hf`.
        (b"\x01h", "08"),  # FoxIO Python wrote `\x01h`. FoxIO Rust wrote `\h`.
        (b"\x00\x01", "01"),  # FoxIO Python wrote no value. FoxIO Rust wrote `00`.
    ],
)
def test_a_control_byte_writes_the_hex_form_and_never_the_value_99(alpn_bytes, expected):
    """The hex form reads the byte and not the tshark escape text of FoxIO Rust.

    #811 reverses the `99` of #162 for a control byte, because the FoxIO rule of
    `technical_details/JA4.md:95-101` treats it as any other byte that is not alphanumeric.
    """
    assert compute_alpn_value(alpn_bytes) == expected


@pytest.mark.parametrize(
    "alpn_bytes,expected",
    [
        # FoxIO Python wrote `h�` and FoxIO Rust wrote `h9` at `27f0cbf9`.
        (b"h\xab", "6b"),
        # FoxIO Python wrote `99` and FoxIO Rust wrote `9h` at `27f0cbf9`.
        (b"\xabh", "a8"),
        # FoxIO Python wrote `0�` and FoxIO Rust wrote `09` at `27f0cbf9`.
        (b"\x30\x31\xab\xcd", "3d"),
    ],
)
def test_a_byte_of_0x80_or_higher_writes_its_hex_digit(alpn_bytes, expected):
    """#811 reverses the `9` that #789 wrote for a byte of `0x80` or higher."""
    assert compute_alpn_value(alpn_bytes) == expected


def test_the_capture_carries_every_alpn_value_the_measurement_names():
    """`alpn-condition.pcap` holds the first ALPN value of every row of `STREAMS`."""
    from scapy.all import Raw, rdpcap

    from ja4plus.utils.tls_utils import parse_tls_handshake

    first_values = []
    for packet in rdpcap(str(CAPTURE_PATH)):
        if not packet.haslayer(Raw):
            continue
        info = parse_tls_handshake(bytes(packet[Raw].load))
        if info and info.get("type") == "client_hello":
            first_values.append(info["alpn_raw"][0])

    assert first_values == [stream.alpn for stream in STREAMS]


def test_the_capture_produces_the_alpn_characters_the_table_records():
    """The produced JA4 value of each stream carries the ALPN characters of its row."""
    produced = produced_ja4_values()

    assert [alpn_characters(value) for value in produced] == [stream.produced for stream in STREAMS]


def test_the_expected_file_holds_the_foxio_python_alpn_characters():
    """The expected-output file is the FoxIO Python measurement, on every method."""
    entries = load_expected()

    for method in ALPN_METHODS:
        characters = [alpn_characters(entry["{}.1".format(method)]) for entry in entries]
        assert characters == [stream.foxio_python for stream in STREAMS], method


def test_the_expected_file_holds_one_entry_for_each_stream():
    """Each stream of the capture reaches the expected-output file, on its own port."""
    entries = load_expected()

    assert [entry["stream"] for entry in entries] == list(range(len(STREAMS)))
    assert [entry["srcport"] for entry in entries] == [
        str(FIRST_CLIENT_PORT + index) for index in range(len(STREAMS))
    ]


def test_every_stream_differs_from_the_others_in_the_alpn_characters_alone():
    """The hash halves are the same on every stream, so the ALPN field is the variable.

    The seven client hellos carry the same ciphers and the same extensions, so the JA4
    prefix and both hashes are invariant. That invariance is what lets a reader compare
    the expected values of two streams directly.
    """
    entries = load_expected()

    for method in ALPN_METHODS:
        values = [entry["{}.1".format(method)] for entry in entries]
        prefixes = {value.split("_")[0][:8] for value in values}
        remainders = {value.split("_", 1)[1] for value in values}
        assert prefixes == {"t13d0304"}, method
        assert len(remainders) == 1, method


@pytest.mark.parametrize("index", DISPUTED_STREAMS, ids=_stream_id)
def test_the_produced_value_matches_neither_foxio_implementation(index):
    """Each disputed stream produces a value that neither FoxIO implementation holds.

    The produced value comes from the capture. The FoxIO Python value comes from the
    expected-output file. This comparison therefore reads two artifacts, not one table.
    """
    stream = STREAMS[index]
    produced = alpn_characters(produced_ja4_values()[index])
    expected = alpn_characters(load_expected()[index]["JA4.1"])

    assert produced == stream.produced
    assert expected == stream.foxio_python
    assert produced != expected
    assert produced != stream.foxio_rust


@pytest.mark.parametrize("index", HEX_FORM_STREAMS, ids=_stream_id)
def test_a_hex_form_stream_produces_neither_foxio_value_at_27f0cbf9(index):
    """Each stream that the ruling of #811 reaches differs from both measured values.

    The expected-output file holds the FoxIO Python value at `27f0cbf9`, so the produced
    value differs from the file, and the register holds the stream under #811.
    """
    stream = STREAMS[index]
    produced = alpn_characters(produced_ja4_values()[index])
    expected = alpn_characters(load_expected()[index]["JA4.1"])

    assert produced == stream.produced
    assert produced != expected
    assert produced != stream.foxio_rust


def test_every_stream_departs_from_the_expected_file_since_the_ruling_of_811():
    """No stream agrees with the expected-output file, so every stream holds an entry."""
    assert DEPARTING_STREAMS == tuple(range(len(STREAMS)))


@pytest.mark.parametrize("index", DEPARTING_STREAMS, ids=_stream_id)
def test_the_deviation_register_holds_each_departing_stream(index):
    """Every stream that differs from the file carries a decided entry of its ruling.

    The register entry is what makes the conformance suite report the divergence. An
    unregistered departing stream would fail the suite, and a stream that stops
    diverging fails it too, because the entry is strict. #162 owns the control byte and
    the one-byte alphanumeric value, and #811 owns the hex form of every other value.
    """
    register = load_register()
    port = FIRST_CLIENT_PORT + index

    for method in ALPN_METHODS:
        key = value_key(CAPTURE_PATH.name, index, port, method, 1)
        assert key in register, key
        assert register[key].issue == STREAMS[index].issue, key
        assert register[key].decided is True, key


@pytest.mark.parametrize("index", DEPARTING_STREAMS, ids=_stream_id)
def test_each_register_entry_states_the_output_of_both_foxio_implementations(index):
    """The cause text of each departing entry names both measured FoxIO values."""
    register = load_register()
    stream = STREAMS[index]
    cause = register[value_key(CAPTURE_PATH.name, index, FIRST_CLIENT_PORT + index, "JA4", 1)].cause

    assert "FoxIO Python" in cause
    assert "FoxIO Rust" in cause
    if stream.foxio_rust is not None:
        assert stream.foxio_rust in cause
