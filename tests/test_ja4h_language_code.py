"""The JA4H language code follows `decode_http_lang` of the FoxIO dissector.

FoxIO commit 58ea0c18 changed the loop. It reads until it holds four output characters,
skips whitespace and `-`, writes a letter in lower case, and writes every other byte as
two hex digits. The vector is `http-accept-language.pcap` at FoxIO commit aaf21130.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from scapy.all import IP, TCP, Raw, rdpcap

from ja4plus.fingerprinters.ja4h import JA4HFingerprinter, generate_ja4h

CAPTURE = Path(__file__).parent / "data" / "foxio_aaf21130" / "http-accept-language.pcap"

# Expected part a and hash of each request, from
# wireshark/test/testdata/http-accept-language.pcap.json at aaf21130.
EXPECTED = [
    "ge11nn03enus_ea59799162d6_000000000000_000000000000",
    "ge11nn03enus_ea59799162d6_000000000000_000000000000",
    "ge11nn03enus_ea59799162d6_000000000000_000000000000",
    "ge11nn03da00_ea59799162d6_000000000000_000000000000",
    "ge11nn03enus_ea59799162d6_000000000000_000000000000",
    "ge11nn03ruru_ea59799162d6_000000000000_000000000000",
    "ge11nn03da00_ea59799162d6_000000000000_000000000000",
    "ge11nn032a00_ea59799162d6_000000000000_000000000000",
]


def _lang_code(value: str | bytes) -> str:
    raw = value if isinstance(value, bytes) else value.encode("utf-8")
    data = b"GET / HTTP/1.1\r\nHost: a\r\nAccept-Language: " + raw + b"\r\n\r\n"
    fingerprint = generate_ja4h(IP() / TCP(sport=1, dport=80) / Raw(load=data))
    assert fingerprint is not None
    return fingerprint.split("_")[0][-4:]


@pytest.mark.parametrize(
    ("value", "code"),
    [
        ("  en - US", "enus"),
        ("e-n-U-S", "enus"),
        ("*", "2a00"),
        ("x1", "x310"),
        ("1", "3100"),
        ("e1", "e310"),
        ("en-US,en;q=0.9", "enus"),
        ("da, en-GB;q=0.8", "da00"),
        ("en;q=0.9", "en00"),
        ("a*b", "a2ab"),
        ("abc*", "abc2"),
        ("abcdef", "abcd"),
    ],
)
def test_the_language_code_follows_the_foxio_rule(value: str, code: str) -> None:
    assert _lang_code(value) == code


def test_a_digit_is_written_as_two_hex_digits() -> None:
    assert _lang_code("x1") == "x310"
    assert _lang_code("1x") == "31x0"


def test_a_non_ascii_character_writes_the_hex_of_its_first_utf8_bytes() -> None:
    # U+00E9 is the bytes 0xC3 0xA9. The C code reads one byte at a time.
    assert _lang_code("é") == "c3a9"


def test_the_capture_holds_eight_requests_with_the_foxio_values() -> None:
    fingerprinter = JA4HFingerprinter()
    results = []
    for packet in rdpcap(str(CAPTURE)):
        value = fingerprinter.process_packet(packet)
        if value is not None:
            results.append(value)
    assert len(results) == 8
    for got, want in zip(results, EXPECTED, strict=True):
        assert got.split("_")[0] == want.split("_")[0]
        assert got.split("_")[1] == want.split("_")[1]
