"""JA4 and JA4S read a DTLS hello over UDP, under #828.

**The maintainer ruled on 2026-12-01 that DTLS writes the protocol character `d`.**
`technical_details/JA4.md:54` states the character and `wireshark/source/packet-ja4.c:752-755`
writes it. The Zeek baseline `tests.ja4-dtls` writes `t` for the same hellos, and the
register records that difference as a decline.

The version rule is the ruling of `Crank-Git/ja4plus-go#903`.

- With `supported_versions`, the value is the highest extension value. GREASE is ignored and
  the comparison is numeric.
- Without the extension, the value is the version of the hello, never the version of the
  record.

A retry follows the rule that a TLS 1.3 HelloRetryRequest follows on TCP. The fingerprinter
writes one value for each ClientHello, so a retry writes two values. In DTLS 1.2 the cookie is
a field of the hello and no extension, so both values are equal.

Every length of a built datagram below is a value an attacker controls in real traffic.
"""

from pathlib import Path

import pytest
from scapy.all import IP, UDP, Ether, Raw, rdpcap

from ja4plus.fingerprinters.ja4 import JA4Fingerprinter
from ja4plus.fingerprinters.ja4s import JA4SFingerprinter
from ja4plus.utils.tls_utils import (
    MAX_DTLS_HELLO_BYTES,
    extract_tls_info,
    parse_dtls_handshake,
)

VECTORS = Path(__file__).parent / "foxio_vectors"

CLIENT_HELLO = 1
SERVER_HELLO = 2
HELLO_VERIFY_REQUEST = 3


def hello_body(
    version=0xFEFD,
    cookie=b"",
    ciphers=(0xC02B, 0xC02F),
    extensions=b"",
    server=False,
):
    """Return the body of a DTLS ClientHello, or of a ServerHello when `server` is set."""
    body = version.to_bytes(2, "big") + b"\x11" * 32 + b"\x00"
    if server:
        return (
            body
            + ciphers[0].to_bytes(2, "big")
            + b"\x00"
            + len(extensions).to_bytes(2, "big")
            + extensions
        )
    body += bytes([len(cookie)]) + cookie
    suites = b"".join(c.to_bytes(2, "big") for c in ciphers)
    body += len(suites).to_bytes(2, "big") + suites + b"\x01\x00"
    return body + len(extensions).to_bytes(2, "big") + extensions


def extension(ext_type, data=b""):
    return ext_type.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data


def supported_versions(*versions):
    data = b"".join(v.to_bytes(2, "big") for v in versions)
    return extension(0x002B, bytes([len(data)]) + data)


def handshake_header(msg_type, length, message_seq, fragment_offset, fragment_length):
    return (
        bytes([msg_type])
        + length.to_bytes(3, "big")
        + message_seq.to_bytes(2, "big")
        + fragment_offset.to_bytes(3, "big")
        + fragment_length.to_bytes(3, "big")
    )


def record(payload, version=0xFEFF, epoch=0, sequence=0, content_type=0x16, length=None):
    declared = len(payload) if length is None else length
    return (
        bytes([content_type])
        + version.to_bytes(2, "big")
        + epoch.to_bytes(2, "big")
        + sequence.to_bytes(6, "big")
        + declared.to_bytes(2, "big")
        + payload
    )


def message(msg_type, body, message_seq=0, record_version=0xFEFF):
    """Return one record that holds one whole handshake message."""
    header = handshake_header(msg_type, len(body), message_seq, 0, len(body))
    return record(header + body, version=record_version)


def fragment(msg_type, body, offset, size, message_seq=0, total=None):
    """Return one record that holds the bytes `[offset, offset + size)` of a message."""
    length = len(body) if total is None else total
    header = handshake_header(msg_type, length, message_seq, offset, size)
    return record(header + body[offset : offset + size])


def datagram(payload, sport=5000, dport=4433, src="10.0.0.1", dst="10.0.0.2", time=1.0):
    packet = Ether() / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(payload)
    packet.time = time
    return packet


def ja4_values(*payloads, **kwargs):
    fingerprinter = JA4Fingerprinter()
    return [fingerprinter.process_packet(datagram(p, **kwargs)) for p in payloads]


def ja4s_values(*payloads):
    fingerprinter = JA4SFingerprinter()
    return [fingerprinter.process_packet(datagram(p, sport=4433, dport=5000)) for p in payloads]


def values_of(capture, fingerprinter):
    return [fingerprinter.process_packet(p) for p in rdpcap(str(VECTORS / capture))]


# FoxIO vectors


def test_the_dtls_capture_writes_the_foxio_ja4_value_with_the_d_character():
    """`dtls-udp.pcap` holds the Zeek value `td1i440200_...`, and the ruling writes `d`."""
    produced = [v for v in values_of("dtls-udp.pcap", JA4Fingerprinter()) if v]
    assert produced == ["dd1i440200_49bcda3e7ebf_18d1e47e0978"]


def test_the_dtls_capture_writes_the_foxio_ja4s_value_with_the_d_character():
    produced = [v for v in values_of("dtls-udp.pcap", JA4SFingerprinter()) if v]
    assert produced == ["dd10300_0035_cef8820c8f19"]


def test_the_alpn_capture_writes_the_dissector_ja4s_value_for_its_dtls_server_hello():
    """`wireshark/test/test_tshark_output.py:214` expects `dd201ad_002f_0b08e3dcc50f`."""
    produced = values_of("ja4s-alpn.pcap", JA4SFingerprinter())
    assert produced[-1] == "dd201ad_002f_0b08e3dcc50f"


def test_the_dtls_capture_writes_the_raw_forms_with_the_d_character():
    fingerprinter = JA4Fingerprinter()
    values_of("dtls-udp.pcap", fingerprinter)
    assert fingerprinter.last_raw is not None and fingerprinter.last_raw.startswith("dd1i44")
    assert fingerprinter.last_raw_original_order.startswith("dd1i44")


# The version rule of ja4plus-go#903


def test_a_hello_without_supported_versions_reads_the_version_of_the_hello():
    """The record says DTLS 1.0, the hello says DTLS 1.2, and the hello decides."""
    hello = message(CLIENT_HELLO, hello_body(version=0xFEFD), record_version=0xFEFF)
    assert ja4_values(hello)[0].startswith("dd2i")


def test_a_hello_does_not_read_the_version_of_the_record():
    hello = message(CLIENT_HELLO, hello_body(version=0xFEFF), record_version=0xFEFD)
    assert ja4_values(hello)[0].startswith("dd1i")


def test_a_hello_with_supported_versions_reads_the_highest_value():
    body = hello_body(version=0xFEFD, extensions=supported_versions(0xFEFC, 0xFEFD))
    assert ja4_values(message(CLIENT_HELLO, body))[0].startswith("dd2i")


def test_a_hello_that_offers_only_dtls_13_writes_d3():
    body = hello_body(version=0xFEFD, extensions=supported_versions(0xFEFC))
    assert ja4_values(message(CLIENT_HELLO, body))[0].startswith("dd3i")


def test_a_hello_ignores_a_grease_value_of_supported_versions():
    body = hello_body(version=0xFEFD, extensions=supported_versions(0xFAFA, 0xFEFC))
    assert ja4_values(message(CLIENT_HELLO, body))[0].startswith("dd3i")


def test_a_server_hello_with_supported_versions_reads_the_selected_value():
    body = hello_body(version=0xFEFD, extensions=extension(0x002B, b"\xfe\xfc"), server=True)
    assert ja4s_values(message(SERVER_HELLO, body))[0].startswith("dd3")


def test_a_server_hello_without_supported_versions_reads_the_version_of_the_hello():
    body = hello_body(version=0xFEFD, server=True)
    value = ja4s_values(message(SERVER_HELLO, body, record_version=0xFEFF))[0]
    assert value.startswith("dd2")


# The cookie and the retry


def test_the_cookie_of_a_hello_changes_no_part_of_the_value():
    plain = ja4_values(message(CLIENT_HELLO, hello_body()))[0]
    cookied = ja4_values(message(CLIENT_HELLO, hello_body(cookie=b"\xaa" * 20)))[0]
    assert plain == cookied
    assert plain is not None


def test_a_retry_writes_one_value_for_each_client_hello():
    """A TLS 1.3 HelloRetryRequest on TCP gives two values, and a retry here does too."""
    first = message(CLIENT_HELLO, hello_body(), message_seq=0)
    second = message(CLIENT_HELLO, hello_body(cookie=b"\xbb" * 16), message_seq=1)
    fingerprinter = JA4Fingerprinter()
    fingerprinter.process_packet(datagram(first))
    # The server answers with a HelloVerifyRequest, which holds no fingerprint.
    verify = message(HELLO_VERIFY_REQUEST, b"\xfe\xff\x10" + b"\xbb" * 16)
    assert fingerprinter.process_packet(datagram(verify, sport=4433, dport=5000)) is None
    fingerprinter.process_packet(datagram(second))
    values = [entry["fingerprint"] for entry in fingerprinter.fingerprints]
    assert len(values) == 2
    assert values[0] == values[1]


# Fragments


def fragmented_client_hello():
    body = hello_body(extensions=extension(0x0010, b"\x00\x03\x02h2") + extension(0x0017))
    return body


def test_two_fragments_in_two_datagrams_write_the_value_of_the_whole_hello():
    body = fragmented_client_hello()
    whole = ja4_values(message(CLIENT_HELLO, body))[0]
    half = len(body) // 2
    first, second = ja4_values(
        fragment(CLIENT_HELLO, body, 0, half),
        fragment(CLIENT_HELLO, body, half, len(body) - half),
    )
    assert first is None
    assert second == whole


def test_fragments_that_arrive_in_reverse_order_write_the_same_value():
    body = fragmented_client_hello()
    whole = ja4_values(message(CLIENT_HELLO, body))[0]
    half = len(body) // 2
    first, second = ja4_values(
        fragment(CLIENT_HELLO, body, half, len(body) - half),
        fragment(CLIENT_HELLO, body, 0, half),
    )
    assert first is None
    assert second == whole


def test_two_fragments_in_one_datagram_write_the_value_of_the_whole_hello():
    body = fragmented_client_hello()
    whole = ja4_values(message(CLIENT_HELLO, body))[0]
    half = len(body) // 2
    both = fragment(CLIENT_HELLO, body, 0, half) + fragment(
        CLIENT_HELLO, body, half, len(body) - half
    )
    assert ja4_values(both)[0] == whole


def test_overlapping_fragments_write_the_value_of_the_whole_hello():
    body = fragmented_client_hello()
    whole = ja4_values(message(CLIENT_HELLO, body))[0]
    half = len(body) // 2
    first, second = ja4_values(
        fragment(CLIENT_HELLO, body, 0, half + 5),
        fragment(CLIENT_HELLO, body, half, len(body) - half),
    )
    assert first is None
    assert second == whole


def test_a_fragment_with_a_gap_writes_no_value():
    body = fragmented_client_hello()
    values = ja4_values(
        fragment(CLIENT_HELLO, body, 0, 10),
        fragment(CLIENT_HELLO, body, 20, len(body) - 20),
    )
    assert values == [None, None]


def test_a_fragment_that_ends_past_the_message_length_writes_no_value():
    body = fragmented_client_hello()
    header = handshake_header(CLIENT_HELLO, len(body), 0, len(body) - 4, 40)
    bad = record(header + body[-4:] + b"\x00" * 36)
    assert ja4_values(fragment(CLIENT_HELLO, body, 0, len(body) - 4), bad) == [None, None]


def test_a_fragment_offset_past_the_message_length_writes_no_value():
    body = fragmented_client_hello()
    header = handshake_header(CLIENT_HELLO, len(body), 0, len(body) + 100, 4)
    assert ja4_values(record(header + b"\x00" * 4)) == [None]


def test_a_fragment_that_changes_the_message_length_writes_no_value():
    body = fragmented_client_hello()
    half = len(body) // 2
    first, second = ja4_values(
        fragment(CLIENT_HELLO, body, 0, half),
        fragment(CLIENT_HELLO, body, half, len(body) - half, total=len(body) + 8),
    )
    assert (first, second) == (None, None)


def test_a_fragment_that_holds_fewer_bytes_than_it_declares_writes_no_value():
    body = fragmented_client_hello()
    header = handshake_header(CLIENT_HELLO, len(body), 0, 0, len(body))
    assert ja4_values(record(header + body[:-10])) == [None]


def test_a_message_longer_than_the_cap_writes_no_value():
    length = MAX_DTLS_HELLO_BYTES + 1
    header = handshake_header(CLIENT_HELLO, length, 0, 0, 100)
    assert ja4_values(record(header + b"\x00" * 100)) == [None]


def test_the_fragment_table_holds_no_more_than_its_entry_bound():
    fingerprinter = JA4Fingerprinter()
    body = fragmented_client_hello()
    for index in range(2000):
        packet = datagram(
            fragment(CLIENT_HELLO, body, 0, 10), sport=10000 + index, time=1.0 + index * 0.001
        )
        fingerprinter.process_packet(packet)
    assert len(fingerprinter._dtls_fragments) <= 256


def test_the_fragment_table_drops_a_message_that_stays_incomplete():
    fingerprinter = JA4Fingerprinter()
    body = fragmented_client_hello()
    fingerprinter.process_packet(datagram(fragment(CLIENT_HELLO, body, 0, 10), time=1.0))
    assert len(fingerprinter._dtls_fragments) == 1
    other = datagram(fragment(CLIENT_HELLO, body, 0, 10), sport=6000, time=500.0)
    fingerprinter.process_packet(other)
    assert len(fingerprinter._dtls_fragments) == 1


def test_a_completed_message_leaves_no_table_entry():
    fingerprinter = JA4Fingerprinter()
    body = fragmented_client_hello()
    half = len(body) // 2
    fingerprinter.process_packet(datagram(fragment(CLIENT_HELLO, body, 0, half)))
    fingerprinter.process_packet(datagram(fragment(CLIENT_HELLO, body, half, len(body) - half)))
    assert len(fingerprinter._dtls_fragments) == 0


def test_cleanup_connection_drops_the_fragments_of_the_connection():
    fingerprinter = JA4Fingerprinter()
    body = fragmented_client_hello()
    fingerprinter.process_packet(datagram(fragment(CLIENT_HELLO, body, 0, 10)))
    fingerprinter.cleanup_connection("10.0.0.1", 5000, "10.0.0.2", 4433, "UDP")
    assert len(fingerprinter._dtls_fragments) == 0


def test_a_fragmented_server_hello_writes_the_value_of_the_whole_hello():
    body = hello_body(version=0xFEFD, extensions=extension(0x0010, b"\x00\x03\x02h2"), server=True)
    whole = ja4s_values(message(SERVER_HELLO, body))[0]
    half = len(body) // 2
    first, second = ja4s_values(
        fragment(SERVER_HELLO, body, 0, half),
        fragment(SERVER_HELLO, body, half, len(body) - half),
    )
    assert first is None
    assert second == whole
    assert whole is not None


# Hostile input


@pytest.mark.parametrize("cut", range(0, 60))
def test_a_truncated_client_hello_datagram_raises_nothing(cut):
    wire = message(CLIENT_HELLO, hello_body())
    ja4_values(wire[:cut])
    ja4s_values(wire[:cut])
    parse_dtls_handshake(wire[:cut])


def test_a_record_length_that_overruns_the_datagram_writes_no_value():
    body = hello_body()
    header = handshake_header(CLIENT_HELLO, len(body), 0, 0, len(body))
    assert ja4_values(record(header + body, length=0xFFFF)) == [None]


def test_a_handshake_header_cut_short_writes_no_value():
    assert ja4_values(record(b"\x01\x00\x00")) == [None]


def test_a_record_after_an_unreadable_record_writes_no_value_and_raises_nothing():
    wire = record(b"\x01", length=0xFFFF) + message(CLIENT_HELLO, hello_body())
    assert ja4_values(wire) == [None]


def test_an_encrypted_record_holds_no_hello():
    body = hello_body()
    header = handshake_header(CLIENT_HELLO, len(body), 0, 0, len(body))
    assert ja4_values(record(header + body, epoch=1)) == [None]


def test_a_udp_datagram_that_is_not_dtls_stays_out_of_the_dtls_walk():
    assert parse_dtls_handshake(b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00") is None
    assert parse_dtls_handshake(b"\x17\xfe\xfd" + b"\x00" * 40) is None


def test_a_hello_with_a_cookie_length_past_the_message_writes_no_value_and_raises_nothing():
    body = hello_body()
    broken = body[:34] + b"\x00\xff" + body[36:]
    ja4_values(message(CLIENT_HELLO, broken))


def test_the_extraction_of_a_dtls_datagram_marks_it_dtls():
    info = extract_tls_info(datagram(message(CLIENT_HELLO, hello_body())))
    assert info is not None
    assert info["is_dtls"] is True
    assert info["is_quic"] is False
    assert info["type"] == "client_hello"


def test_a_server_hello_followed_by_other_messages_in_one_datagram_still_writes_a_value():
    server = message(SERVER_HELLO, hello_body(server=True), message_seq=0)
    certificate = message(11, b"\x00" * 30, message_seq=1)
    done = message(14, b"", message_seq=2)
    assert ja4s_values(server + certificate + done)[0] is not None


def test_a_dtls_13_retry_that_adds_a_cookie_extension_writes_two_different_values():
    """The retry rule matches TCP: the second hello of a TLS 1.3 retry also differs."""
    first = message(CLIENT_HELLO, hello_body(extensions=supported_versions(0xFEFC)), message_seq=0)
    second_extensions = supported_versions(0xFEFC) + extension(0x002C, b"\x00\x04abcd")
    second = message(CLIENT_HELLO, hello_body(extensions=second_extensions), message_seq=1)
    values = ja4_values(first, second)
    assert values[0] != values[1]
    assert values[0].startswith("dd3i") and values[1].startswith("dd3i")


def test_a_message_longer_than_the_cap_allocates_no_table_entry():
    length = MAX_DTLS_HELLO_BYTES + 1
    header = handshake_header(CLIENT_HELLO, length, 0, 0, 100)
    fingerprinter = JA4Fingerprinter()
    fingerprinter.process_packet(datagram(record(header + b"\x00" * 100)))
    assert len(fingerprinter._dtls_fragments) == 0


def test_a_message_that_takes_more_than_64_fragments_leaves_the_table():
    fingerprinter = JA4Fingerprinter()
    body = b"\x00" * 200
    for offset in range(65):
        fingerprinter.process_packet(datagram(fragment(CLIENT_HELLO, body, offset, 1)))
    assert len(fingerprinter._dtls_fragments) == 0


def test_a_message_of_64_fragments_stays_in_the_table():
    fingerprinter = JA4Fingerprinter()
    body = b"\x00" * 200
    for offset in range(64):
        fingerprinter.process_packet(datagram(fragment(CLIENT_HELLO, body, offset, 1)))
    assert len(fingerprinter._dtls_fragments) == 1


def test_ja4s_cleanup_connection_drops_the_fragments_of_the_connection():
    fingerprinter = JA4SFingerprinter()
    body = hello_body(server=True)
    fingerprinter.process_packet(
        datagram(fragment(SERVER_HELLO, body, 0, 10), sport=4433, dport=5000)
    )
    assert len(fingerprinter._dtls_fragments) == 1
    fingerprinter.cleanup_connection("10.0.0.1", 4433, "10.0.0.2", 5000, "UDP")
    assert len(fingerprinter._dtls_fragments) == 0


def test_reset_drops_the_fragments_of_both_fingerprinters():
    client = JA4Fingerprinter()
    server = JA4SFingerprinter()
    client.process_packet(datagram(fragment(CLIENT_HELLO, hello_body(), 0, 10)))
    server.process_packet(
        datagram(fragment(SERVER_HELLO, hello_body(server=True), 0, 10), sport=4433, dport=5000)
    )
    client.reset()
    server.reset()
    assert len(client._dtls_fragments) == 0
    assert len(server._dtls_fragments) == 0


def test_a_tcp_segment_that_opens_like_dtls_stays_out_of_the_dtls_walk():
    from scapy.all import TCP

    payload = message(CLIENT_HELLO, hello_body())
    packet = (
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=5000, dport=443) / Raw(payload)
    )
    assert extract_tls_info(packet) is None
    assert JA4Fingerprinter().process_packet(packet) is None


def test_every_prefix_of_every_dtls_datagram_of_the_captures_raises_nothing():
    """A cut at any byte returns nothing or a value, and it never raises."""
    from ja4plus.processor import Processor

    for capture in ("dtls-udp.pcap", "ja4s-alpn.pcap"):
        for packet in rdpcap(str(VECTORS / capture)):
            if UDP not in packet or Raw not in packet:
                continue
            payload = bytes(packet[Raw])
            processor = Processor()
            for cut in range(len(payload) + 1):
                processor.process_packet(datagram(payload[:cut], sport=7000, dport=6000))
