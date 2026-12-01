"""Tests that the dissector adapter trusts no field of an expected-output file.

`tests/wireshark_reference.py` maps each frame of a FoxIO Wireshark dissector file to its
stream. The maintainer ruled on 2026-12-01 that the adapter reads its input with the same
hostile-input discipline as the library, and #814 records the ruling. A frame number is a
length field of the file: it names a position in the capture, and nothing proves the
capture holds that position.
"""

import json
from pathlib import Path

import pytest

from tests import wireshark_reference
from tests.wireshark_reference import dissector_values, frame_number, index_dissector

VECTORS_DIR = Path(__file__).parent / "foxio_vectors"

# A small capture. The cases below replace its dissector file with a file of their own, so
# each case reads hostile records against frames that exist.
CAPTURE = "ssh2-malformed.pcap"


@pytest.mark.parametrize(
    "text",
    ["0", "-1", "24", "99999999999999999999", "x", "", " 3", "3 ", "٣", "1.5", None, 3],
    ids=[
        "zero",
        "negative",
        "one-past-the-end",
        "huge",
        "not-a-number",
        "empty",
        "leading-space",
        "trailing-space",
        "arabic-indic-digit",
        "fraction",
        "null",
        "integer-not-string",
    ],
)
def test_the_frame_reader_rejects_a_number_that_names_no_frame(text):
    assert frame_number(text, 23) is None


def test_the_frame_reader_accepts_the_first_and_the_last_frame():
    assert frame_number("1", 23) == 1
    assert frame_number("23", 23) == 23


def _write_file(directory, records):
    path = directory / "{}.json".format(CAPTURE)
    path.write_text(json.dumps(records))
    return path


def _with_directory(monkeypatch, directory):
    monkeypatch.setattr(wireshark_reference, "WIRESHARK_DIR", directory)


def test_a_record_that_names_no_frame_of_the_capture_adds_no_value(tmp_path, monkeypatch):
    records = [
        {"_source": {"layers": {"frame.number": ["9999"], "ja4.ja4ssh": ["c1s1_c1s1_c1s1"]}}},
        {"_source": {"layers": {"frame.number": ["0"], "ja4.ja4ssh": ["c1s1_c1s1_c1s1"]}}},
        {"_source": {"layers": {"frame.number": ["1", "2"], "ja4.ja4ssh": ["c1s1_c1s1_c1s1"]}}},
        {"_source": {"layers": {"ja4.ja4ssh": ["c1s1_c1s1_c1s1"]}}},
    ]
    _write_file(tmp_path, records)
    _with_directory(monkeypatch, tmp_path)
    assert dissector_values(CAPTURE, VECTORS_DIR / CAPTURE) == []


def test_a_malformed_record_adds_no_value_and_raises_nothing(tmp_path, monkeypatch):
    records = [
        "not a record",
        {"_source": "not a map"},
        {"_source": {"layers": ["not", "a", "map"]}},
        {"_source": {"layers": {"frame.number": ["1"], "ja4.ja4ssh": "not a list"}}},
        {"_source": {"layers": {"frame.number": ["1"], "ja4.ja4ssh": [7, None]}}},
    ]
    _write_file(tmp_path, records)
    _with_directory(monkeypatch, tmp_path)
    assert dissector_values(CAPTURE, VECTORS_DIR / CAPTURE) == []


def test_a_file_that_holds_no_list_adds_no_value(tmp_path, monkeypatch):
    _write_file(tmp_path, {"frame.number": ["1"]})
    _with_directory(monkeypatch, tmp_path)
    assert dissector_values(CAPTURE, VECTORS_DIR / CAPTURE) == []


def test_a_timing_key_reaches_no_method(tmp_path, monkeypatch):
    records = [{"_source": {"layers": {"frame.number": ["1"], "ja4.ja4l_delta": ["27.2"]}}}]
    _write_file(tmp_path, records)
    _with_directory(monkeypatch, tmp_path)
    assert dissector_values(CAPTURE, VECTORS_DIR / CAPTURE) == []


def test_the_adapter_numbers_the_values_of_one_stream_in_frame_order():
    """`ssh2.pcapng` stream 15 holds a JA4T value on its first SYN and on each retransmission."""
    streams = index_dissector("ssh2.pcapng")
    counts = sorted(len(stream.methods.get("JA4T", {})) for stream in streams.values())
    assert counts[-1] == 5
    for stream in streams.values():
        frames = [stream.frames[("JA4T", n)] for n in sorted(stream.methods.get("JA4T", {}))]
        assert frames == sorted(frames)


def test_the_adapter_takes_the_stream_index_of_the_frozen_file():
    """A stream the frozen FoxIO Python file holds keeps its index, so a register key holds."""
    streams = index_dissector("ssh2.pcapng")
    indexes = {stream.index for stream in streams.values()}
    assert 14 in indexes
    assert any(str(index).startswith("w") for index in indexes)


def test_the_adapter_reads_a_dhcpv6_value_as_ja4d6():
    """The dissector writes `ja4.ja4d` for both DHCP families, and ja4plus names two methods."""
    methods = {
        method for stream in index_dissector("dhcpv6.pcap").values() for method in stream.methods
    }
    assert methods == {"JA4D6"}
