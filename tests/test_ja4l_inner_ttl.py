"""JA4L reads the TTL from the innermost IP header of a tunnel (#813).

FoxIO commit `b59250b8` changed the Zeek reference. `connection_SYN_packet` builds its
record from the inner headers, so a tunneled connection reports the inner TTL and never
the TTL of the tunnel. `tests/foxio_vectors/geneve.pcap` holds four connections.
Two of them travel inside GENEVE with an outer TTL of 200 and an inner TTL of 60 or 50.
`zeek/testing/Baseline/tests.ja4-conn-geneve/output` expects `125000_60` for every
JA4L-S value and `62500_50` for every JA4L-C value.
"""

from pathlib import Path

from scapy.all import IP, UDP, rdpcap

from ja4plus.fingerprinters.ja4l import JA4LFingerprinter

CAPTURE = Path(__file__).parent / "foxio_vectors" / "geneve.pcap"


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


def test_a_tunneled_connection_holds_the_inner_ttl_of_the_zeek_baseline():
    # The capture holds the handshake and no application data, so no packet fills
    # point `F` and no value exists. The Zeek baseline writes the two TTLs at the
    # handshake, and the connection state holds them from there on.
    fingerprinter = JA4LFingerprinter()
    for packet in rdpcap(str(CAPTURE)):
        fingerprinter.process_packet(packet)
    held = {
        (conn["ttls"].get("server"), conn["ttls"].get("client"))
        for conn in fingerprinter.connections.values()
    }
    # The tunnel TTL is 200, and no connection holds it.
    assert held == {(60, 50)}
    assert len(fingerprinter.connections) == 4


def test_the_capture_holds_no_value_because_no_application_packet_exists():
    # `wireshark_expected/geneve.pcap.json` holds no JA4L value either.
    assert values_of(CAPTURE) == {}
