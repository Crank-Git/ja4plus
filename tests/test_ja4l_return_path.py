"""The JA4L return path reports the same client values the stored list holds.

`process_packet` returned a client value for every packet that moved the client
measurement point, and the stored list held one client value for one connection. #156
measured that gap as 98 returned values against 60 stored values. #825 closed it for a
TCP connection: the fingerprinter now reports the client value once, on the packet that
fills point `F`, and the stored list holds that value.

A client value reaches a caller in two places. `process_packet` returns the first value
of a packet, and `last_extra_fingerprints` holds every later one. The processor reads
both. These cases count both places, so they fail when a second report of one connection
returns.
"""

from functools import lru_cache
from pathlib import Path

import pytest
from scapy.all import rdpcap

from ja4plus.fingerprinters.ja4l import JA4LFingerprinter

VECTORS_DIR = Path(__file__).parent / "foxio_vectors"

# The client value counts of every committed vector, as (returned, stored). `returned`
# counts the values `process_packet` and `last_extra_fingerprints` report. `stored`
# counts the entries the fingerprinter holds when the capture ends. A capture that holds
# no TCP connection with a packet at point `F` reports no value, and that is why seven
# captures hold zero.
CLIENT_VALUE_COUNTS = {
    "CVE-2018-6794.pcap": (0, 0),
    "badcurveball.pcap": (1, 1),
    "browsers-x509.pcapng": (3, 3),
    "chrome-cloudflare-quic-with-secrets.pcapng": (2, 2),
    "gre-erspan-vxlan.pcap": (0, 0),
    "gre-sample.pcap": (1, 1),
    "http-empty-useragent.pcap": (0, 0),
    "http1-with-cookies.pcapng": (0, 0),
    "http2-with-cookies.pcapng": (1, 1),
    "https-connect.pcap": (1, 1),
    "https3-301-get.pcap": (1, 1),
    "ipv6.pcapng": (0, 0),
    "latest.pcapng": (5, 5),
    "macos_tcp_flags.pcap": (1, 1),
    "socks-https-example.pcap": (3, 3),
    "socks4-https.pcap": (0, 0),
    "ssh-r.pcap": (3, 3),
    "ssh-scp-1050.pcap": (1, 1),
    "ssh2-malformed.pcap": (1, 1),
    "ssh2-moloch-crash.pcap": (1, 1),
    "ssh2.pcapng": (8, 8),
    "sshv1.pcap": (1, 1),
    "tcpdump-geneve.pcap": (1, 1),
    "tls-alpn-h2.pcap": (0, 0),
    "tls3.pcapng": (13, 13),
    "v6.pcap": (1, 1),
}

# The totals of the table above. The reference reports one client value for one
# connection, so both counts hold the same number.
RETURNED_TOTAL = 49
STORED_TOTAL = 49


@lru_cache(maxsize=None)
def client_value_counts(capture_name):
    """Return the client value counts of one capture, as (returned, stored).

    The result is cached on the capture name, because two cases read one capture. Do
    not change the result.

    Args:
        capture_name: The file name of a capture under `tests/foxio_vectors`.

    Returns:
        A (returned, stored) pair. `returned` counts the packets for which
        `process_packet` returns a `JA4L-C=` value. `stored` counts the `JA4L-C=`
        entries the fingerprinter holds when the capture ends.
    """
    fingerprinter = JA4LFingerprinter()
    returned = 0
    for packet in rdpcap(str(VECTORS_DIR / capture_name)):
        value = fingerprinter.process_packet(packet)
        for reported in [value, *fingerprinter.last_extra_fingerprints]:
            if reported and reported.startswith("JA4L-C="):
                returned += 1
    stored = sum(
        1
        for entry in fingerprinter.get_fingerprints()
        if entry["fingerprint"].startswith("JA4L-C=")
    )
    return returned, stored


@pytest.mark.skipif(
    not (VECTORS_DIR / "badcurveball.pcap").exists(), reason="FoxIO vectors are absent"
)
class TestTheJA4LReturnPathAgainstTheStoredList:
    """Measure the client values the return path reports against the stored list."""

    @pytest.mark.parametrize("capture_name", sorted(CLIENT_VALUE_COUNTS))
    def test_one_capture_reports_the_counts_the_table_holds(self, capture_name):
        assert client_value_counts(capture_name) == CLIENT_VALUE_COUNTS[capture_name]

    def test_the_return_path_reports_as_many_client_values_as_the_stored_list_holds(self):
        returned = sum(client_value_counts(name)[0] for name in CLIENT_VALUE_COUNTS)
        stored = sum(client_value_counts(name)[1] for name in CLIENT_VALUE_COUNTS)
        assert (returned, stored) == (RETURNED_TOTAL, STORED_TOTAL)

    def test_the_return_path_reports_each_client_value_once(self):
        # A capture that returned a value twice would break this rule, and it would
        # reach a caller as a repeated measurement of one connection.
        for name in CLIENT_VALUE_COUNTS:
            returned, stored = client_value_counts(name)
            assert returned == stored, name
