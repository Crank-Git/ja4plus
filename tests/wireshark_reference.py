"""Read the FoxIO Wireshark dissector files into one value set for each stream.

The dissector writes one record for each frame, and it names the frame by
`frame.number`. The conformance suite compares one value set for each stream. This
module reads the capture, maps each frame to its stream, and gives each value an
occurrence number in frame order. The maintainer ruled the shape on 2026-12-01, and #814
records the ruling.

## How one frame reaches one stream

The adapter reads the endpoints of a frame with `packet_endpoints` of
`ja4plus/utils/packet_utils.py`. That function names the outer address pair and the
innermost port pair, which is the pair every fingerprinter of `ja4plus` reports. The
adapter therefore keys a dissector value and a produced value on the same identity.

The adapter numbers the streams of one capture in the order their first packet appears,
once for TCP and once for UDP. Wireshark numbers `tcp.stream` and `udp.stream` the same
way. Where the frozen FoxIO Python file holds the same stream, the adapter takes the index
and the port of that file, so a register key that names the stream stays valid.

## Hostile input

Every expected-output file and every capture is input that this project did not write.
The adapter trusts no frame number it reads. A frame number that is not a decimal string,
that is below 1, or that is past the last packet of the capture names no frame. A record
that names no frame adds no value, and the adapter raises nothing for it. A packet that
carries no address layer or no port layer names no stream, and its values reach the
identity None, so the occurrence-key comparison still counts them.

The adapter reads no length field of a packet itself. It reads the fields that scapy
dissected, through the same two helpers the library uses.
"""

import json
import logging
from functools import lru_cache
from pathlib import Path

from tests.conformance_index import ReferenceStream, index_expected, stream_identity

logger = logging.getLogger(__name__)

VECTORS_DIR = Path(__file__).parent / "foxio_vectors"
WIRESHARK_DIR = VECTORS_DIR / "wireshark_expected"

# The key the dissector writes for the frame number.
FRAME_KEY = "frame.number"

# The dissector key of each method, and the method name the suite uses. The dissector
# writes `ja4.ja4d` for DHCP and for DHCPv6, and `ja4plus` names the second method
# JA4D6, so `_method_of` reads the address family of the frame for that one key.
# `ja4.ja4l_delta` and `ja4.ja4ls_delta` hold a timing reading and no fingerprint, so no
# method reads them.
DISSECTOR_METHODS = {
    "ja4.ja4s": "JA4S",
    "ja4.ja4s_r": "JA4S_r",
    "ja4.ja4h": "JA4H",
    "ja4.ja4h_r": "JA4H_r",
    "ja4.ja4h_ro": "JA4H_ro",
    "ja4.ja4x": "JA4X",
    "ja4.ja4x_r": "JA4X_r",
    "ja4.ja4l": "JA4L-C",
    "ja4.ja4ls": "JA4L-S",
    "ja4.ja4ssh": "JA4SSH",
    "ja4.ja4t": "JA4T",
    "ja4.ja4ts": "JA4TS",
    "ja4.ja4d": "JA4D",
}

# The keys the dissector writes that hold no fingerprint value.
TIMING_KEYS = frozenset({"ja4.ja4l_delta", "ja4.ja4ls_delta"})

# Every method this module can report.
METHODS = tuple(sorted(set(DISSECTOR_METHODS.values()) | {"JA4D6"}))


def dissector_path(capture):
    """Return the path of the dissector file of one capture."""
    return WIRESHARK_DIR / "{}.json".format(capture)


def frame_number(text, frame_count):
    """Return the frame number a record names, or None.

    Args:
        text: The value the record holds under `frame.number`.
        frame_count: The number of packets the capture holds.

    Returns:
        The frame number, counted from 1. None when the text is not a decimal string or
        when it names no packet of the capture.
    """
    if not isinstance(text, str) or not text.isdecimal() or not text.isascii():
        return None
    number = int(text)
    if number < 1 or number > frame_count:
        return None
    return number


class FrameStream:
    """The stream of one frame.

    Attributes:
        identity: The direction-free stream identity, or None.
        protocol: `tcp`, `udp`, or None when the frame carries no port layer.
        ipv6: True when the outer address layer is IPv6.
        src: The source address of the frame.
        src_port: The source port of the frame, as a string.
        dst: The destination address of the frame.
        dst_port: The destination port of the frame, as a string.
    """

    __slots__ = ("identity", "protocol", "ipv6", "src", "src_port", "dst", "dst_port")

    def __init__(self, identity, protocol, ipv6, src, src_port, dst, dst_port):
        self.identity = identity
        self.protocol = protocol
        self.ipv6 = ipv6
        self.src = src
        self.src_port = src_port
        self.dst = dst
        self.dst_port = dst_port


def _frame_stream(packet):
    """Return the FrameStream of one packet."""
    from scapy.all import TCP, UDP, IPv6

    from ja4plus.utils.packet_utils import packet_endpoints
    from ja4plus.utils.tunnels import innermost_layer

    endpoints = packet_endpoints(packet)
    port_layer = innermost_layer(packet, (TCP, UDP))
    if port_layer is None or None in endpoints.values():
        return FrameStream(None, None, IPv6 in packet, None, None, None, None)
    protocol = "tcp" if isinstance(port_layer, TCP) else "udp"
    src, dst = str(endpoints["src"]), str(endpoints["dst"])
    src_port, dst_port = str(endpoints["srcport"]), str(endpoints["dstport"])
    return FrameStream(
        stream_identity(src, src_port, dst, dst_port),
        protocol,
        IPv6 in packet,
        src,
        src_port,
        dst,
        dst_port,
    )


@lru_cache(maxsize=None)
def frame_streams(pcap_path):
    """Return the FrameStream of every frame of one capture, and the stream numbers.

    The result is cached on the capture path, because one capture carries many cases.
    Do not change the result.

    Args:
        pcap_path: The path of the capture file.

    Returns:
        A pair. The first item is a tuple of FrameStream, one for each frame, in frame
        order. The second item maps a stream identity to the pair (stream number, source
        port of the first frame).
    """
    # `ja4plus` loads the scapy layers that dissect ERSPAN, VXLAN and Geneve, and a reader
    # that skips this import finds no port layer inside a tunnel.
    import ja4plus  # noqa: F401
    from scapy.all import rdpcap

    streams = []
    numbers = {}
    counters = {"tcp": 0, "udp": 0}
    for packet in rdpcap(str(pcap_path)):
        frame = _frame_stream(packet)
        streams.append(frame)
        if frame.identity is None or frame.identity in numbers:
            continue
        numbers[frame.identity] = (counters[frame.protocol], frame.src_port)
        counters[frame.protocol] += 1
    return tuple(streams), numbers


def _method_of(key, frame):
    """Return the method name of one dissector key on one frame, or None."""
    method = DISSECTOR_METHODS.get(key)
    if method == "JA4D" and frame.ipv6:
        return "JA4D6"
    return method


def dissector_values(capture, pcap_path=None):
    """Return every (frame, FrameStream, method, value) the dissector file of one capture holds.

    Args:
        capture: The capture file name.
        pcap_path: The path of the capture. The default is the vector of that name.

    Returns:
        A list of tuples in the order the file holds them. The list is empty when the
        file is absent. A record that names no frame of the capture adds nothing.
    """
    path = dissector_path(capture)
    if not path.is_file():
        return []
    with open(path) as handle:
        document = json.load(handle)
    frames, _ = frame_streams(pcap_path or VECTORS_DIR / capture)
    values = []
    if not isinstance(document, list):
        return values
    for record in document:
        layers = _layers(record)
        if layers is None:
            continue
        numbers = layers.get(FRAME_KEY)
        if not isinstance(numbers, list) or len(numbers) != 1:
            continue
        number = frame_number(numbers[0], len(frames))
        if number is None:
            logger.debug("%s names a frame the capture does not hold: %r", capture, numbers)
            continue
        frame = frames[number - 1]
        for key, items in layers.items():
            method = _method_of(key, frame)
            if method is None or not isinstance(items, list):
                continue
            for value in items:
                if isinstance(value, str):
                    values.append((number, frame, method, value))
    return values


def _layers(record):
    """Return the layer map of one dissector record, or None."""
    if not isinstance(record, dict):
        return None
    source = record.get("_source")
    if not isinstance(source, dict):
        return None
    layers = source.get("layers")
    return layers if isinstance(layers, dict) else None


def index_dissector(capture, pcap_path=None):
    """Return the streams of one dissector file, in the shape `index_expected` returns.

    Args:
        capture: The capture file name.
        pcap_path: The path of the capture. The default is the vector of that name.

    Returns:
        A map of stream identity to ReferenceStream. Each method maps an occurrence
        number, counted from 1 in frame order, to the value. The map also holds the
        frame of each value under `frames`, as a map of (method, occurrence) to frame.
    """
    pcap_path = pcap_path or VECTORS_DIR / capture
    _, numbers = frame_streams(pcap_path)
    frozen = _frozen_streams(capture)
    streams = {}
    for number, frame, method, value in dissector_values(capture, pcap_path):
        stream = streams.get(frame.identity)
        if stream is None:
            stream = _reference_stream(frame, numbers, frozen)
            streams[frame.identity] = stream
        occurrences = stream.methods.setdefault(method, {})
        occurrence = len(occurrences) + 1
        occurrences[occurrence] = value
        stream.frames[(method, occurrence)] = number
    return streams


def _frozen_streams(capture):
    """Return the streams of the frozen FoxIO Python file of one capture."""
    path = VECTORS_DIR / "{}.json".format(capture)
    if not path.is_file():
        return {}
    with open(path) as handle:
        return index_expected(json.load(handle))


def _reference_stream(frame, numbers, frozen):
    """Return an empty ReferenceStream for the stream of one frame."""
    known = frozen.get(frame.identity)
    if known is not None:
        stream = ReferenceStream(known.identity, known.index, known.label, known.src_port, {})
    elif frame.identity is None:
        stream = ReferenceStream(None, "?", "stream=? address unknown", "0", {})
    else:
        index, src_port = numbers[frame.identity]
        stream = ReferenceStream(
            frame.identity,
            "w{}".format(index) if frame.protocol == "tcp" else "wu{}".format(index),
            "stream=w{} {}:{} -> {}:{}".format(
                index, frame.src, frame.src_port, frame.dst, frame.dst_port
            ),
            src_port,
            {},
        )
    stream.frames = {}
    return stream
