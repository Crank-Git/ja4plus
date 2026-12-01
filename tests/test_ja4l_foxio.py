"""JA4L value tests derived from the FoxIO vectors.

Each test names one vector, one stream and the value the FoxIO expected-output file
holds. The vectors live under `tests/foxio_vectors`, and `tests/foxio_vectors/NOTICE`
names the upstream commit.

The reference computes a TCP JA4L value from six measurement points:

- `A` is the first TCP SYN, and it carries the client TTL.
- `B` is the first TCP SYN-ACK, and it carries the server TTL.
- `C` is the last TCP packet that carries the relative sequence number 1 and the
  relative acknowledgement number 1, and that holds no complete HTTP request.
- `D` is the first client packet with payload, after the handshake ACK.
- `E` is the first server packet with payload after `D`.
- `F` is the first client packet with payload after `E`.

The QUIC form reads the Initial packets and the Handshake packets instead.

`JA4L-S` is half the time from `A` to `B`, then the TTL, then half the time from `D` to
`E`. `JA4L-C` is half the time from `B` to `C`, then the TTL, then half the time from `E`
to `F`. Both values appear on the packet that fills `F`.
"""

from pathlib import Path

import pytest
from scapy.all import IP, UDP, Raw, rdpcap

from ja4plus.fingerprinters.ja4l import JA4LFingerprinter
from tests.quic_builder import handshake_packet

VECTORS_DIR = Path(__file__).parent / "foxio_vectors"


def values_of(capture_name):
    """Return the JA4L values one capture produces, grouped by connection key.

    Args:
        capture_name: The file name of a capture under `tests/foxio_vectors`.

    Returns:
        A map of connection key to the list of values, in the order the fingerprinter
        emitted them.
    """
    fingerprinter = JA4LFingerprinter()
    for packet in rdpcap(str(VECTORS_DIR / capture_name)):
        fingerprinter.process_packet(packet)
    produced = {}
    for entry in fingerprinter.get_fingerprints():
        produced.setdefault(entry["connection"], []).append(entry["fingerprint"])
    return produced


def values_on(capture_name, connection_key):
    """Return the values one capture produces on one connection."""
    return values_of(capture_name).get(connection_key, [])


BADCURVEBALL = "tcp_172.130.128.76:55318_54.226.182.138:443"
BROWSERS_X509 = "tcp_13.107.21.239:443_172.27.7.31:54524"
LATEST_HTTP = "tcp_172.16.225.48:52939_23.43.242.57:80"
EMPTY_USERAGENT = "tcp_::1:9200_::1:57722"
GRE_SAMPLE = "tcp_172.27.1.66:40264_66.59.109.137:22"
SSH2_QUIC = "udp_142.251.41.46:443_172.16.225.48:61861"
CLOUDFLARE_QUIC = "udp_2001:db8:1::1:50280_2606:4700:10::6816:826:443"
TLS3_QUIC = "udp_104.21.234.234:443_192.168.1.169:61884"
SSH2_QUIC_SERVER_ONLY = "udp_142.251.32.74:443_172.16.225.48:51810"

# Every connection of `ssh2.pcapng` that produces a JA4L value. The capture also holds
# 11 connections that carry a SYN and no SYN-ACK, and this list names none of them. It
# also names the two HTTP connections on port 80, because the client sends no second
# payload packet there and no packet fills point `F`. The expected-output file names
# neither one. It also names no QUIC connection whose capture ends before a client Handshake packet
# fills point `D`, because the reference publishes no server value without that packet.
# `udp_142.251.32.74:443_172.16.225.48:51810` is such a connection.
SSH2_CONNECTIONS = [
    "tcp_146.112.255.155:443_172.16.225.48:57368",
    "tcp_172.16.225.48:57371_34.248.242.11:443",
    "tcp_172.16.225.48:57374_52.178.17.3:443",
    "tcp_172.16.225.48:57375_204.79.197.220:443",
    "tcp_172.16.225.48:57376_52.86.25.233:443",
    "tcp_172.16.225.48:57377_54.160.114.75:22",
    "udp_142.251.41.46:443_172.16.225.48:61861",
]


@pytest.mark.skipif(
    not (VECTORS_DIR / "badcurveball.pcap").exists(), reason="FoxIO vectors are absent"
)
class TestJA4LAgainstTheFoxIOVectors:
    """Compare the JA4L values of one vector against the FoxIO expected output."""

    def test_the_server_value_holds_half_the_time_from_the_syn_to_the_syn_ack(self):
        # badcurveball.pcap: SYN at +0 us, SYN-ACK at +1563 us, server TTL 238. Part c is
        # 9042 us, half the time from the first server payload to the next client one.
        assert "JA4L-S=781_238_9042" in values_on("badcurveball.pcap", BADCURVEBALL)

    def test_the_client_value_measures_to_the_first_client_data_packet(self):
        # browsers-x509.pcapng stream 0: SYN-ACK at +3815 us, Client Hello at +4371 us.
        # The bare ACK at +3927 us gives 56. The dissector holds `56_128_3758`, and #826
        # owns the difference in part b. Part c agrees with the dissector.
        assert "JA4L-C=278_128_3758" in values_on("browsers-x509.pcapng", BROWSERS_X509)

    def test_an_http_stream_with_no_second_client_payload_gives_no_value(self):
        # latest.pcapng stream 6 carries one complete GET request and its answer. The
        # client sends no later payload packet, so no packet fills point `F`. The
        # dissector writes no value for the stream either. The header-block cases of
        # `test_ja4l_header_block_terminator.py` hold the rule for point `C`.
        assert values_on("latest.pcapng", LATEST_HTTP) == []

    def test_a_partial_http_request_gives_no_value_without_a_later_client_payload(self):
        # http-empty-useragent.pcap sends the request line, the header and the blank
        # line in three packets, and the client sends nothing after the answer. No
        # packet fills point `F`, and the dissector writes no value.
        assert values_on("http-empty-useragent.pcap", EMPTY_USERAGENT) == []

    def test_the_fingerprinter_reads_the_inner_ttl_of_a_gre_capture(self):
        # gre-sample.pcap holds a TCP session inside GRE. The Zeek reference reads the
        # TTL of the inner layer since FoxIO commit b59250b8 (#813), where the FoxIO
        # Python file still holds the outer values 236 and 255.
        produced = values_on("gre-sample.pcap", GRE_SAMPLE)
        assert "JA4L-S=22952_63_44015" in produced
        assert "JA4L-C=26150_64_63648" in produced

    def test_the_fingerprinter_groups_a_mirrored_capture_by_its_inner_connection(self):
        # gre-erspan-vxlan.pcap is an ERSPAN mirror. Every packet travels from
        # 100.20.9.2 to 100.20.9.1, so the outer address pair names no direction. The
        # inner session 10.16.27.12:65174 to 10.16.27.131:80 names both directions. The
        # client sends no payload after the answer, so the capture holds no value, and
        # the connection state holds the two inner TTLs.
        fingerprinter = JA4LFingerprinter()
        for packet in rdpcap(str(VECTORS_DIR / "gre-erspan-vxlan.pcap")):
            fingerprinter.process_packet(packet)
        assert len(fingerprinter.connections) == 1
        conn = next(iter(fingerprinter.connections.values()))
        assert (conn["ttls"]["server"], conn["ttls"]["client"]) == (64, 64)
        assert values_of("gre-erspan-vxlan.pcap") == {}

    def test_the_quic_form_reads_the_initial_and_the_handshake_packets(self):
        # ssh2.pcapng stream 36 is QUIC. JA4L-S measures the two Initial packets, and
        # JA4L-C measures the last server Handshake packet to the first client one.
        produced = values_on("ssh2.pcapng", SSH2_QUIC)
        assert "JA4L-S=5389_57_quic" in produced
        assert "JA4L-C=169_128_quic" in produced

    def test_the_quic_server_point_skips_an_initial_packet_that_carries_no_server_hello(self):
        # chrome-cloudflare-quic-with-secrets.pcapng stream 0, port 50280. The server
        # sends an Initial packet at +18569 us that holds an ACK frame, and a second
        # one at +21981 us that holds the whole ServerHello. The reference reads the
        # second one.
        assert "JA4L-S=10990_56_quic" in values_on(
            "chrome-cloudflare-quic-with-secrets.pcapng", CLOUDFLARE_QUIC
        )

    def test_the_quic_server_point_reads_the_second_initial_packet_of_a_short_handshake(self):
        # tls3.pcapng stream 25, port 61884. The server sends an Initial packet at
        # +6102 us that holds an ACK frame, and a second one at +7166 us that holds
        # the whole ServerHello. The capture ends before a Handshake packet moves, so
        # the reference publishes no server value from the capture alone. Two packets
        # built here, past the end of the capture, complete the handshake and prove
        # the value the two Initial packets gave.
        fingerprinter = JA4LFingerprinter()
        last_moment = 0.0
        for packet in rdpcap(str(VECTORS_DIR / "tls3.pcapng")):
            fingerprinter.process_packet(packet)
            if hasattr(packet, "time"):
                last_moment = max(last_moment, float(packet.time))
        assert [
            entry for entry in fingerprinter.get_fingerprints() if entry["connection"] == TLS3_QUIC
        ] == []

        server_handshake = (
            IP(src="104.21.234.234", dst="192.168.1.169")
            / UDP(sport=443, dport=61884)
            / Raw(load=handshake_packet())
        )
        server_handshake.time = last_moment + 0.001
        fingerprinter.process_packet(server_handshake)

        client_handshake = (
            IP(src="192.168.1.169", dst="104.21.234.234")
            / UDP(sport=61884, dport=443)
            / Raw(load=handshake_packet())
        )
        client_handshake.time = last_moment + 0.002
        result = fingerprinter.process_packet(client_handshake)

        assert result == "JA4L-S=3583_57_quic"

    def test_a_cut_short_connection_of_ssh2_produces_no_value(self):
        # ssh2.pcapng holds 11 TCP connections that carry a SYN and no SYN-ACK, such as
        # 172.16.225.48:57360 to 192.168.1.13:80 and 10.244.39.47:5000 to
        # 172.16.225.48:57361. The expected-output file names none of them. This case
        # states the whole key set, because an absence test that names one key passes
        # when the key format changes. Read #156 for the measurement.
        assert sorted(values_of("ssh2.pcapng")) == SSH2_CONNECTIONS

    def test_a_quic_connection_that_completes_the_handshake_after_the_capture_ends(self):
        # ssh2.pcapng stream 33 carries a client Initial packet and a server Initial
        # packet, and it ends before a Handshake packet moves. The reference publishes
        # the server value on the packet that fills point `D`, so the capture alone
        # gives no value. Two packets built here, past the end of the capture, complete
        # the handshake and prove the value the capture's two Initial packets gave.
        fingerprinter = JA4LFingerprinter()
        last_moment = 0.0
        for packet in rdpcap(str(VECTORS_DIR / "ssh2.pcapng")):
            fingerprinter.process_packet(packet)
            if hasattr(packet, "time"):
                last_moment = max(last_moment, float(packet.time))
        assert [
            entry
            for entry in fingerprinter.get_fingerprints()
            if entry["connection"] == SSH2_QUIC_SERVER_ONLY
        ] == []

        server_handshake = (
            IP(src="142.251.32.74", dst="172.16.225.48")
            / UDP(sport=443, dport=51810)
            / Raw(load=handshake_packet())
        )
        server_handshake.time = last_moment + 0.001
        fingerprinter.process_packet(server_handshake)

        client_handshake = (
            IP(src="172.16.225.48", dst="142.251.32.74")
            / UDP(sport=51810, dport=443)
            / Raw(load=handshake_packet())
        )
        client_handshake.time = last_moment + 0.002
        result = fingerprinter.process_packet(client_handshake)

        assert result == "JA4L-S=16192_57_quic"

    def test_the_fingerprinter_emits_one_client_value_for_one_connection(self):
        produced = values_on("badcurveball.pcap", BADCURVEBALL)
        client_values = [value for value in produced if value.startswith("JA4L-C=")]
        assert client_values == ["JA4L-C=2181_64_114797"]
