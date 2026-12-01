"""JA4L reads the TTL from the innermost IP header of a tunnel (#813).

FoxIO commit `b59250b8` changed the Zeek reference. `connection_SYN_packet` builds its
record from the inner headers, so a tunneled connection reports the inner TTL and never
the TTL of the tunnel. `tests/data/foxio_aaf21130/geneve.pcap` holds four connections.
Two of them travel inside GENEVE with an outer TTL of 200 and an inner TTL of 60 or 50.
`zeek/testing/Baseline/tests.ja4-conn-geneve/output` expects `125000_60` for every
JA4L-S value and `62500_50` for every JA4L-C value.
"""

from pathlib import Path

from scapy.all import IP, UDP, rdpcap

from ja4plus.fingerprinters.ja4l import JA4LFingerprinter

CAPTURE = Path(__file__).parent / "data" / "foxio_aaf21130" / "geneve.pcap"


def values_of(path):
    """Return the stored JA4L values of one capture, grouped by connection key."""
    fingerprinter = JA4LFingerprinter()
    for packet in rdpcap(str(path)):
        fingerprinter.process_packet(packet)
    produced = {}
    for entry in fingerprinter.get_fingerprints():
        produced.setdefault(entry["connection"], []).append(entry["fingerprint"])
    return produced


def test_the_capture_carries_a_tunnel_ttl_that_differs_from_the_inner_ttl():
    # Guards the vector: without a differing outer TTL the cases below prove nothing.
    packets = [p for p in rdpcap(str(CAPTURE)) if p.haslayer(UDP) and p[UDP].dport == 6081]
    assert packets
    assert {p[IP].ttl for p in packets} == {200}


def test_a_tunneled_connection_reports_the_inner_ttl_of_the_zeek_baseline():
    assert values_of(CAPTURE) == {
        "tcp_10.0.0.1:12345_10.0.0.2:443": ["JA4L-S=125000_60", "JA4L-C=62500_50"],
        "tcp_192.168.1.1:54321_192.168.1.2:443": ["JA4L-S=125000_60", "JA4L-C=62500_50"],
        "tcp_10.0.0.1:40000_10.0.0.2:8443": ["JA4L-S=125000_60"],
        "tcp_192.168.1.1:40001_192.168.1.2:8443": ["JA4L-S=125000_60"],
    }


def test_no_value_of_the_capture_carries_the_tunnel_ttl():
    values = [v for group in values_of(CAPTURE).values() for v in group]
    assert len(values) == 6
    assert not [v for v in values if v.endswith("_200")]
