"""JA4H tests for the method code of field a1.

The maintainer ruled on 2026-12-01, on Crank-Git/ja4plus-go#906 for both repositories,
that the method code follows the 43-method table of the dissector and writes `00` for
any other method. #838 holds this half. The table below is a verbatim copy of
`wireshark/source/packet-ja4.c:1106-1151` at FoxIO `aaf2113`.
"""

import pytest
from scapy.all import IP, TCP, Raw

from ja4plus.fingerprinters.ja4h import JA4HFingerprinter, _generate_ja4h_from_info

DISSECTOR_TABLE = (
    ("ACL", "ac"),
    ("BASELINE-CONTROL", "ba"),
    ("BIND", "bi"),
    ("CHECKIN", "cn"),
    ("CHECKOUT", "ct"),
    ("CONNECT", "co"),
    ("COPY", "cy"),
    ("DELETE", "de"),
    ("GET", "ge"),
    ("HEAD", "he"),
    ("LABEL", "la"),
    ("LINK", "li"),
    ("LOCK", "lo"),
    ("MERGE", "me"),
    ("MKACTIVITY", "ma"),
    ("MKCALENDAR", "mc"),
    ("MKCOL", "ml"),
    ("MKREDIRECTREF", "mr"),
    ("MKWORKSPACE", "mw"),
    ("MOVE", "mo"),
    ("M-SEARCH", "ms"),
    ("NOTIFY", "no"),
    ("OPTIONS", "op"),
    ("PATCH", "pa"),
    ("POST", "po"),
    ("PRI", "pr"),
    ("PROPFIND", "pf"),
    ("PROPPATCH", "pp"),
    ("PURGE", "pr"),
    ("PUT", "pu"),
    ("REBIND", "rb"),
    ("REPORT", "rp"),
    ("SEARCH", "se"),
    ("SUBSCRIBE", "su"),
    ("TRACE", "tr"),
    ("UNBIND", "ub"),
    ("UNCHECKOUT", "uc"),
    ("UNLINK", "ui"),
    ("UNLOCK", "uo"),
    ("UNSUBSCRIBE", "un"),
    ("UPDATE", "up"),
    ("UPDATEREDIRECTREF", "ur"),
    ("VERSION-CONTROL", "ve"),
)


def _info(method):
    return {
        "method": method,
        "version": "HTTP/1.1",
        "headers": ["Host"],
        "cookie_pairs": [],
        "language": "",
    }


def _code(method):
    value = _generate_ja4h_from_info(_info(method))
    assert value is not None
    return value[:2]


def test_the_table_holds_43_methods():
    assert len(DISSECTOR_TABLE) == 43


@pytest.mark.parametrize("method,code", DISSECTOR_TABLE)
def test_writes_the_dissector_code_for_each_method(method, code):
    assert _code(method) == code


@pytest.mark.parametrize("method,code", DISSECTOR_TABLE)
def test_matches_the_method_without_regard_to_case(method, code):
    assert _code(method.lower()) == code
    assert _code(method.title()) == code


@pytest.mark.parametrize("method", ["BREW", "PROPFINDX", "G", "", "FOO-BAR", "GE", "\u017fEARCH"])
def test_writes_00_for_a_method_outside_the_table(method):
    assert _code(method) == "00"


@pytest.mark.parametrize(
    "method,code",
    [("COPY", "cy"), ("PROPFIND", "pf"), ("MKCOL", "ml"), ("PURGE", "pr"), ("CHECKIN", "cn")],
)
def test_writes_the_code_the_two_character_rule_got_wrong(method, code):
    assert _code(method) == code


@pytest.mark.parametrize("method,code", [("PROPFIND", "pf"), ("BREW", "00"), ("get", "ge")])
def test_the_processor_writes_the_table_code_from_a_packet(method, code):
    data = f"{method} / HTTP/1.1\r\nHost: a\r\n\r\n".encode()
    packet = (
        IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=40000, dport=80, flags="PA", seq=1)
        / Raw(data)
    )
    fingerprinter = JA4HFingerprinter()
    fingerprinter.process_packet(packet)
    entries = fingerprinter.get_fingerprints()
    assert entries
    assert entries[0]["fingerprint"][:2] == code
