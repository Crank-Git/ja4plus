"""
Enhanced TLS utility functions for JA4+ fingerprinting.
"""

# This import makes every annotation a string. No annotation therefore evaluates at
# import time, and a forward reference needs no quotation mark.
from __future__ import annotations

import struct
import logging
from collections.abc import Iterable
from typing import Any, NamedTuple

from scapy.all import Raw, UDP, Packet

from ja4plus.utils.quic_utils import parse_quic_initial

logger = logging.getLogger(__name__)


def extract_tls_info(packet: Packet) -> dict[str, Any] | None:
    """
    Extract TLS information from a packet.

    Checks for QUIC Initial packets on UDP, then for a DTLS hello on UDP, before falling
    through to standard TLS record parsing on TCP.

    Args:
        packet: A network packet

    Returns:
        Dictionary with TLS handshake information or None if not applicable
    """
    if hasattr(packet, "tls_info"):
        # scapy ships no type information, so this attribute reads as `Any`. The local
        # annotation states the type the attribute holds, and it changes no value.
        cached: dict[str, Any] | None = packet.tls_info
        return cached

    if Raw not in packet:
        return None

    try:
        raw_data = bytes(packet[Raw])

        if UDP in packet:
            quic_info = parse_quic_initial(raw_data)
            if quic_info:
                return quic_info

        return parse_hello_bytes(raw_data, UDP in packet)
    except (ValueError, TypeError, AttributeError) as e:
        logger.debug(f"Packet does not contain TLS data: {e}")
        return None


def parse_tls_handshake(raw_data: bytes) -> dict[str, Any] | None:
    """
    Parse the first ClientHello or ServerHello of a TLS segment.

    The walk reads every record of the segment, because a hello does not always start
    the segment. A TLS 1.3 client that answers a HelloRetryRequest puts the
    compatibility-mode ChangeCipherSpec record before its second ClientHello, so the
    first byte of that segment is 0x14.

    Args:
        raw_data: Raw bytes of one TLS segment

    Returns:
        Dictionary with TLS handshake information or None
    """
    offset = 0

    # The per-record length comes from the packet, so the walk bounds every read on the
    # real buffer length. A record header is five bytes, so the walk always advances.
    while offset + 5 <= len(raw_data):
        record_type = raw_data[offset]
        record_length = (raw_data[offset + 3] << 8) | raw_data[offset + 4]

        if record_type == 0x16 and offset + 9 <= len(raw_data):  # 0x16 = Handshake
            handshake_type = raw_data[offset + 5]

            if handshake_type in (1, 2):
                # A handshake record carries one or more handshake messages, so the
                # record length bounds the group and not the hello. A TLS 1.2 server
                # coalesces the ServerHello, the Certificate and the ServerHelloDone
                # into one record that spans several TCP segments, and issue #151 names
                # the three FoxIO streams the record bound rejected.
                handshake_length = int.from_bytes(raw_data[offset + 6 : offset + 9], "big")
                end = offset + 9 + handshake_length
                # A hello the segment cuts holds no cipher and no extension list.
                if end > len(raw_data):
                    return None

                # The slice stops at the end of the hello, because the bytes that follow
                # belong to the next handshake message. A reader that walks into them
                # reports an extension the peer never sent.
                record = raw_data[offset:end]
                if handshake_type == 1:
                    return _parse_client_hello(record)
                return _parse_server_hello(record)

        offset += 5 + record_length

    return None


# The four TLS record content types: ChangeCipherSpec, Alert, Handshake and
# ApplicationData. A byte outside them opens no TLS record.
TLS_RECORD_TYPES = frozenset((0x14, 0x15, 0x16, 0x17))


def client_hello_end(data: bytes) -> int | None:
    """Return the offset where the first ClientHello of the bytes ends, or None.

    The walk reads records the way `parse_tls_handshake` reads them, so a
    ChangeCipherSpec record before the hello counts toward the offset. A caller that
    holds fewer bytes than the offset holds a hello that later segments complete.

    Where the bytes cut the handshake header, the offset is the end of that header. The
    offset then grows once the header arrives, because the header states the length.

    Args:
        data: The bytes of a TCP stream, from the first byte of a TLS record.

    Returns:
        The offset one past the last byte of the hello. Returns None where the bytes
        open no TLS record, or where the first handshake message is no ClientHello.
    """
    offset = 0
    # Each record length comes from the packet, so the walk bounds every read on the
    # real buffer length. A record header is five bytes, so the walk always advances.
    while offset + 5 <= len(data):
        # A stream of another protocol can open with any byte. The version byte narrows
        # the start to a record that names TLS or SSL 3.0.
        if data[offset] not in TLS_RECORD_TYPES or data[offset + 1] != 0x03:
            return None
        if data[offset] == 0x16:
            if offset + 5 < len(data) and data[offset + 5] != 0x01:
                return None
            if offset + 9 > len(data):
                return offset + 9
            return offset + 9 + int.from_bytes(data[offset + 6 : offset + 9], "big")
        offset += 5 + ((data[offset + 3] << 8) | data[offset + 4])
    return None


def _parse_client_hello(raw_data: bytes) -> dict[str, Any] | None:
    """Parse a TLS ClientHello message."""
    if len(raw_data) < 11:
        return None

    # ClientHello version is at offset 9-10 (after record header + handshake header)
    version = (raw_data[9] << 8) | raw_data[10]

    tls_info: dict[str, Any] = {
        "handshake_type": "client_hello",
        "type": "client_hello",
        "version": version,
        "is_quic": False,
        "is_dtls": False,
    }

    # Skip past record header (5) + handshake header (4) + version (2) + random (32)
    pos = 11 + 32

    # Session ID
    if pos + 1 > len(raw_data):
        return tls_info
    session_id_len = raw_data[pos]
    pos += 1 + session_id_len

    # Cipher suites
    if pos + 2 > len(raw_data):
        return tls_info
    cipher_suites_len = (raw_data[pos] << 8) | raw_data[pos + 1]
    pos += 2

    ciphers = []
    for i in range(0, cipher_suites_len, 2):
        if pos + i + 2 > len(raw_data):
            break
        cipher = (raw_data[pos + i] << 8) | raw_data[pos + i + 1]
        ciphers.append(cipher)

    tls_info["ciphers"] = ciphers
    pos += cipher_suites_len

    # Compression methods
    if pos + 1 > len(raw_data):
        return tls_info
    compression_len = raw_data[pos]
    pos += 1 + compression_len

    # Parse extensions
    extensions: list[int] = []
    extension_data: dict[int, Any] = {}
    supported_versions: list[int] = []
    alpn_protocols: list[str] = []
    alpn_raw: list[bytes] = []
    signature_algorithms: list[int] = []
    sni: str | bool | None = None

    if pos + 2 <= len(raw_data):
        extensions_len = (raw_data[pos] << 8) | raw_data[pos + 1]
        pos += 2
        extensions_end = min(pos + extensions_len, len(raw_data))

        while pos + 4 <= extensions_end:
            ext_type = (raw_data[pos] << 8) | raw_data[pos + 1]
            ext_len = (raw_data[pos + 2] << 8) | raw_data[pos + 3]
            ext_data_start = pos + 4
            ext_data_end = min(ext_data_start + ext_len, len(raw_data))

            extensions.append(ext_type)

            # Parse SNI (0x0000)
            if ext_type == 0x0000:
                sni = _parse_sni(raw_data[ext_data_start:ext_data_end])

            # Parse supported_versions (0x002b)
            elif ext_type == 0x002B:
                supported_versions = _parse_supported_versions_client(
                    raw_data[ext_data_start:ext_data_end]
                )

            # Parse ALPN (0x0010)
            elif ext_type == 0x0010:
                alpn_protocols, alpn_raw = _parse_alpn_with_bytes(
                    raw_data[ext_data_start:ext_data_end]
                )

            # Parse signature_algorithms (0x000d)
            elif ext_type == 0x000D:
                signature_algorithms = _parse_signature_algorithms(
                    raw_data[ext_data_start:ext_data_end]
                )

            pos = ext_data_start + ext_len

    tls_info["extensions"] = extensions
    tls_info["extension_data"] = extension_data
    tls_info["supported_versions"] = supported_versions
    tls_info["alpn_protocols"] = alpn_protocols
    tls_info["alpn_raw"] = alpn_raw
    tls_info["signature_algorithms"] = signature_algorithms
    if sni is not None:
        tls_info["sni"] = sni

    return tls_info


def _parse_server_hello(raw_data: bytes) -> dict[str, Any] | None:
    """Parse a TLS ServerHello message."""
    if len(raw_data) < 11:
        return None

    # ServerHello version at offset 9-10
    version = (raw_data[9] << 8) | raw_data[10]

    tls_info: dict[str, Any] = {
        "handshake_type": "server_hello",
        "type": "server_hello",
        "version": version,
        "is_quic": False,
    }

    # Skip past record header (5) + handshake header (4) + version (2) + random (32)
    pos = 11 + 32

    # Session ID
    if pos + 1 > len(raw_data):
        return tls_info
    session_id_len = raw_data[pos]
    pos += 1 + session_id_len

    # Cipher suite (single cipher for ServerHello)
    if pos + 2 > len(raw_data):
        return tls_info
    cipher = (raw_data[pos] << 8) | raw_data[pos + 1]
    tls_info["cipher"] = cipher
    pos += 2

    # Compression method
    if pos + 1 > len(raw_data):
        return tls_info
    pos += 1

    # Parse extensions
    extensions: list[int] = []
    extension_data: dict[int, Any] = {}
    alpn_protocols: list[str] = []
    alpn_raw: list[bytes] = []
    supported_versions: list[int] = []

    if pos + 2 <= len(raw_data):
        extensions_len = (raw_data[pos] << 8) | raw_data[pos + 1]
        pos += 2
        extensions_end = min(pos + extensions_len, len(raw_data))

        while pos + 4 <= extensions_end:
            ext_type = (raw_data[pos] << 8) | raw_data[pos + 1]
            ext_len = (raw_data[pos + 2] << 8) | raw_data[pos + 3]
            ext_data_start = pos + 4
            ext_data_end = min(ext_data_start + ext_len, len(raw_data))

            extensions.append(ext_type)

            # Parse ALPN (0x0010)
            if ext_type == 0x0010:
                alpn_protocols, alpn_raw = _parse_alpn_with_bytes(
                    raw_data[ext_data_start:ext_data_end]
                )
                extension_data[0x0010] = {"protocols": alpn_protocols}

            # Parse supported_versions (0x002b) - server selects one version
            elif ext_type == 0x002B:
                # `ext_len` is the length the packet declares, and `ext_data_end` is the
                # clamp that bounds the bytes the record holds. #617 records that a
                # record which declares two bytes and supplies none raised `IndexError`
                # here.
                if ext_data_end - ext_data_start >= 2:
                    sv = (raw_data[ext_data_start] << 8) | raw_data[ext_data_start + 1]
                    supported_versions = [sv]

            pos = ext_data_start + ext_len

    tls_info["extensions"] = extensions
    tls_info["extension_data"] = extension_data
    tls_info["alpn_protocols"] = alpn_protocols
    tls_info["alpn_raw"] = alpn_raw
    tls_info["supported_versions"] = supported_versions

    # If supported_versions indicates TLS 1.3, update the version
    if supported_versions:
        non_grease = [v for v in supported_versions if not is_grease_value(v)]
        if non_grease:
            tls_info["version"] = non_grease[0]

    return tls_info


def _parse_sni(data: bytes) -> str | bool:
    """Parse Server Name Indication extension data."""
    if len(data) < 5:
        return True  # Extension exists but can't parse hostname

    try:
        # SNI list length (2 bytes)
        _sni_list_len = (data[0] << 8) | data[1]
        pos = 2

        if pos + 3 > len(data):
            return True

        # SNI type (1 byte) - 0 = hostname
        sni_type = data[pos]
        pos += 1

        # Hostname length (2 bytes)
        hostname_len = (data[pos] << 8) | data[pos + 1]
        pos += 2

        if sni_type == 0 and pos + hostname_len <= len(data):
            hostname = data[pos : pos + hostname_len].decode("ascii", errors="ignore")
            return hostname if hostname else True

        return True
    except (ValueError, IndexError, UnicodeDecodeError) as e:
        logger.debug(f"Failed to parse SNI: {e}")
        return True


def _parse_supported_versions_client(data: bytes) -> list[int]:
    """Parse supported_versions extension from ClientHello."""
    versions: list[int] = []
    if len(data) < 1:
        return versions

    try:
        # First byte is the length of the version list
        list_len = data[0]
        pos = 1

        while pos + 2 <= min(1 + list_len, len(data)):
            ver = (data[pos] << 8) | data[pos + 1]
            versions.append(ver)
            pos += 2
    except (ValueError, IndexError) as e:
        logger.debug(f"Failed to parse supported_versions: {e}")

    return versions


def _parse_alpn(data: bytes) -> list[str]:
    """Parse Application-Layer Protocol Negotiation extension data.

    Returns a list of decoded strings. Raw bytes are stored separately on the
    tls_info dict via _parse_alpn_with_bytes() — callers that need byte-level
    fidelity (e.g. JA4 ALPN per PR #277) should use that helper.
    """
    protocols, _ = _parse_alpn_with_bytes(data)
    return protocols


def _parse_alpn_with_bytes(data: bytes) -> tuple[list[str], list[bytes]]:
    """Parse ALPN, returning both decoded strings and original bytes.

    Returns:
        (protocols, raw_protocols) where ``protocols`` is a list of best-effort
        ASCII-decoded strings (errors ignored, non-ASCII bytes dropped) and
        ``raw_protocols`` is a list of the corresponding raw bytes objects.
    """
    protocols: list[str] = []
    raw_protocols: list[bytes] = []
    if len(data) < 2:
        return protocols, raw_protocols

    try:
        alpn_list_len = (data[0] << 8) | data[1]
        pos = 2

        while pos < min(2 + alpn_list_len, len(data)):
            if pos + 1 > len(data):
                break
            proto_len = data[pos]
            pos += 1

            if pos + proto_len > len(data):
                break
            raw = bytes(data[pos : pos + proto_len])
            raw_protocols.append(raw)
            protocols.append(raw.decode("ascii", errors="ignore"))
            pos += proto_len
    except (ValueError, IndexError, UnicodeDecodeError) as e:
        logger.debug(f"Failed to parse ALPN: {e}")

    return protocols, raw_protocols


def _parse_signature_algorithms(data: bytes) -> list[int]:
    """Parse signature_algorithms extension data."""
    algorithms: list[int] = []
    if len(data) < 2:
        return algorithms

    try:
        # Signature algorithms list length (2 bytes)
        list_len = (data[0] << 8) | data[1]
        pos = 2

        while pos + 2 <= min(2 + list_len, len(data)):
            alg = (data[pos] << 8) | data[pos + 1]
            algorithms.append(alg)
            pos += 2
    except (ValueError, IndexError, struct.error) as e:
        logger.debug(f"Failed to parse signature algorithms: {e}")

    return algorithms


def is_grease_value(value: Any) -> bool:
    """
    Check if a value is a TLS GREASE value.

    GREASE values match the pattern 0x?A?A where ? is the same nibble.
    The canonical check is: (value & 0x0F0F) == 0x0A0A and high byte == low byte.

    Known GREASE values: 0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A,
                         0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
                         0xCACA, 0xDADA, 0xEAEA, 0xFAFA
    """
    if not value and value != 0:
        return False

    try:
        if isinstance(value, str):
            int_val = int(value, 16)
        elif isinstance(value, int):
            int_val = value
        else:
            return False

        return (int_val & 0x0F0F) == 0x0A0A and ((int_val >> 8) & 0xFF) == (int_val & 0xFF)
    except (ValueError, TypeError):
        return False


def find_tls_extension(extensions: Iterable[Any], extension_type: Any) -> Any:
    """Find a specific TLS extension by type."""
    for ext in extensions:
        if hasattr(ext, "type") and ext.type == extension_type:
            return ext
    return None


# The DTLS reader stands at the end of the module, so every line that a document cites
# above keeps its number. No module it imports reads this one, so the late import binds
# no cycle.
from ja4plus.utils.packet_utils import packet_endpoints, packet_seconds  # noqa: E402
from ja4plus.utils.state_table import BoundedStateTable  # noqa: E402
from ja4plus.utils.tunnels import innermost_layer  # noqa: E402

# The longest DTLS hello message this reader accepts. RFC 8446 Section 5.1 limits the
# plaintext of one TLS record to 2**14 bytes, and a hello that fits one TLS record fits
# here too. The 24-bit length field of the packet allows 16 MiB, and a reader that
# believed it would allocate that much for one forged fragment.
MAX_DTLS_HELLO_BYTES = 2**14

# The most fragments one hello message may take before the table drops it. A message at
# the byte cap spans 14 fragments of 1200 bytes, so a message that needs more than 64
# is not a hello that a sender built for a path.
MAX_DTLS_FRAGMENTS_PER_MESSAGE = 64

# The most hello messages one fingerprinter holds in pieces. One entry holds two buffers
# of at most `MAX_DTLS_HELLO_BYTES` each, so the table holds at most 8 MiB. A sender
# starts a new entry with one forged fragment, so the table needs this limit.
MAX_DTLS_FRAGMENT_MESSAGES = 256

# The longest an incomplete hello waits for its next fragment. The fragments of one hello
# arrive inside one round trip, and the QUIC fragment table holds the same age.
MAX_DTLS_FRAGMENT_AGE_SECONDS = 30

DTLS_RECORD_HEADER_BYTES = 13
DTLS_HANDSHAKE_HEADER_BYTES = 12
DTLS_HANDSHAKE_RECORD = 0x16
DTLS_CLIENT_HELLO = 1
DTLS_SERVER_HELLO = 2


class DtlsFragment(NamedTuple):
    """One piece of a DTLS handshake message, as one record carries it.

    Args:
        msg_type: The handshake type of the message.
        message_seq: The sequence number the sender gave the message.
        length: The length of the whole message, as the header states it.
        offset: The offset of this piece inside the message.
        data: The bytes of this piece.
    """

    msg_type: int
    message_seq: int
    length: int
    offset: int
    data: bytes


def is_dtls_datagram(raw_data: bytes) -> bool:
    """Return True when the datagram opens with a DTLS handshake record.

    The two bytes are the content type `0x16` and the high byte of a DTLS version. Every
    DTLS version number, `0xFEFF`, `0xFEFD` and `0xFEFC`, opens with `0xFE`.
    """
    return len(raw_data) >= 2 and raw_data[0] == DTLS_HANDSHAKE_RECORD and raw_data[1] == 0xFE


def dtls_hello_fragments(raw_data: bytes) -> list[DtlsFragment]:
    """Return every ClientHello and ServerHello fragment one DTLS datagram carries.

    The walk follows RFC 6347 Section 4.1 and Section 4.2.2. A datagram holds one or more
    13-byte records, and a record holds one or more handshake fragments that each open
    with a 12-byte header. RFC 9147 Section 4 and Section 5.2 keep both layouts for the
    plaintext records of DTLS 1.3. A record of a later epoch holds ciphertext, and the
    walk skips it.

    Every length comes from the packet. The walk bounds each read on the buffer, and it
    stops at the first record or fragment that the buffer cannot hold. A fragment that
    ends past the length of its message, or a message past the cap, is not returned.

    Args:
        raw_data: The payload of one UDP datagram.

    Returns:
        The fragments in wire order. The list is empty when the datagram holds none.
    """
    fragments: list[DtlsFragment] = []
    if not is_dtls_datagram(raw_data):
        return fragments

    offset = 0
    while offset + DTLS_RECORD_HEADER_BYTES <= len(raw_data):
        content_type = raw_data[offset]
        version_high = raw_data[offset + 1]
        epoch = (raw_data[offset + 3] << 8) | raw_data[offset + 4]
        record_length = (raw_data[offset + 11] << 8) | raw_data[offset + 12]
        body_start = offset + DTLS_RECORD_HEADER_BYTES
        body_end = body_start + record_length
        # A record the datagram cuts, or a record that opens no DTLS version, ends the walk.
        if body_end > len(raw_data) or version_high != 0xFE:
            break

        if content_type == DTLS_HANDSHAKE_RECORD and epoch == 0:
            position = body_start
            while position + DTLS_HANDSHAKE_HEADER_BYTES <= body_end:
                msg_type = raw_data[position]
                length = int.from_bytes(raw_data[position + 1 : position + 4], "big")
                message_seq = (raw_data[position + 4] << 8) | raw_data[position + 5]
                fragment_offset = int.from_bytes(raw_data[position + 6 : position + 9], "big")
                fragment_length = int.from_bytes(raw_data[position + 9 : position + 12], "big")
                data_start = position + DTLS_HANDSHAKE_HEADER_BYTES
                data_end = data_start + fragment_length
                # A fragment that the record cuts leaves no later fragment to read.
                if data_end > body_end:
                    break
                if (
                    msg_type in (DTLS_CLIENT_HELLO, DTLS_SERVER_HELLO)
                    and 0 < fragment_length
                    and length <= MAX_DTLS_HELLO_BYTES
                    and fragment_offset + fragment_length <= length
                ):
                    fragments.append(
                        DtlsFragment(
                            msg_type,
                            message_seq,
                            length,
                            fragment_offset,
                            raw_data[data_start:data_end],
                        )
                    )
                position = data_end
        offset = body_end

    return fragments


def dtls_hello_info(msg_type: int, message: bytes) -> dict[str, Any] | None:
    """Return the fields of one whole DTLS ClientHello or ServerHello, or None.

    The existing TLS readers parse the hello, so this function hands them a message in
    the TLS layout. A DTLS ClientHello holds one field that TLS does not: the cookie, a
    one-byte length and the bytes, after the session ID (RFC 6347 Section 4.2.1). The
    function removes the cookie first. A cookie is a field of the hello and no
    extension, so it changes no part of a JA4 value.

    Args:
        msg_type: The handshake type, 1 for a ClientHello and 2 for a ServerHello.
        message: The bytes of the whole message, without the 12-byte header.

    Returns:
        The same dictionary `parse_tls_handshake` returns, with `is_dtls` true. Returns
        None when the message is no hello or the cookie field overruns the message.
    """
    body = message
    if msg_type == DTLS_CLIENT_HELLO:
        # The hello opens with the version (2) and the random (32), then the session ID.
        if len(body) < 35:
            return None
        cookie_length_position = 35 + body[34]
        if cookie_length_position >= len(body):
            return None
        cookie_end = cookie_length_position + 1 + body[cookie_length_position]
        if cookie_end > len(body):
            return None
        body = body[:cookie_length_position] + body[cookie_end:]
    elif msg_type != DTLS_SERVER_HELLO:
        return None

    # The synthetic record and handshake headers carry the TLS layout. The readers use
    # no length field of them, so the zero lengths state nothing the packet did not.
    prefix = b"\x16\x03\x03\x00\x00" + bytes([msg_type]) + b"\x00\x00\x00"
    if msg_type == DTLS_CLIENT_HELLO:
        info = _parse_client_hello(prefix + body)
    else:
        info = _parse_server_hello(prefix + body)
    if info is None:
        return None
    info["is_dtls"] = True
    return info


def parse_dtls_handshake(raw_data: bytes) -> dict[str, Any] | None:
    """Parse the first whole ClientHello or ServerHello of one DTLS datagram.

    A hello that the sender fragments across datagrams is not whole here. The
    fingerprinters collect those fragments in a `dtls_fragment_table`.

    Args:
        raw_data: The payload of one UDP datagram.

    Returns:
        Dictionary with the handshake information, or None.
    """
    for fragment in dtls_hello_fragments(raw_data):
        if fragment.offset == 0 and len(fragment.data) == fragment.length:
            info = dtls_hello_info(fragment.msg_type, fragment.data)
            if info is not None:
                return info
    return None


def parse_hello_bytes(raw_data: bytes, is_udp: bool) -> dict[str, Any] | None:
    """Parse the first hello of the payload of one packet.

    A DTLS record header is 13 bytes and a TLS record header is 5, so the TLS walk reads
    the length of a DTLS record from the wrong bytes. A UDP datagram that opens like DTLS
    therefore never reaches that walk. A TCP segment never reaches the DTLS walk.

    Args:
        raw_data: The payload of one packet.
        is_udp: True when a UDP layer carries the payload.

    Returns:
        Dictionary with the handshake information, or None.
    """
    if is_udp and is_dtls_datagram(raw_data):
        return parse_dtls_handshake(raw_data)
    return parse_tls_handshake(raw_data)


def dtls_fragment_table() -> BoundedStateTable:
    """Return one bounded table for the incomplete DTLS hello messages of one fingerprinter.

    The age pass runs on each packet, because the maximum age is 30 seconds and the
    default pass of `BoundedStateTable` waits for 1000 packets.

    Returns:
        A `BoundedStateTable` that holds the two DTLS fragment limits.
    """
    return BoundedStateTable(
        max_connections=MAX_DTLS_FRAGMENT_MESSAGES,
        max_connection_age=MAX_DTLS_FRAGMENT_AGE_SECONDS,
        eviction_interval=1,
    )


def add_dtls_fragment(
    table: BoundedStateTable, connection: str, fragment: DtlsFragment
) -> dict[str, Any] | None:
    """Add one fragment to the table, and return the hello when the fragment completes it.

    The table key holds the connection, the handshake type and the message sequence
    number, so two messages of one connection never share an entry. RFC 6347 Section 4.2.3
    requires a reader to accept overlapping fragment ranges. The first fragment of a byte
    wins where fragments overlap. A fragment that states another message
    length than the first fragment drops the entry, and so does the sixty-fifth
    fragment of one message.

    Args:
        table: The table `dtls_fragment_table` returned.
        connection: The text key of the connection, in the direction of the fragment.
        fragment: The fragment from `dtls_hello_fragments`, which bounded its fields.

    Returns:
        The parsed hello on the fragment that completes the message, and None otherwise.
    """
    key = f"{connection}/{fragment.msg_type}/{fragment.message_seq}"
    entry = table.get(key)
    if entry is None:
        entry = {
            "length": fragment.length,
            "data": bytearray(fragment.length),
            "have": bytearray(fragment.length),
            "missing": fragment.length,
            "fragments": 0,
        }
        table[key] = entry
    elif entry["length"] != fragment.length or entry["fragments"] >= MAX_DTLS_FRAGMENTS_PER_MESSAGE:
        table.pop(key, None)
        return None

    entry["fragments"] += 1
    start = fragment.offset
    end = start + len(fragment.data)
    have = entry["have"]
    if have[start:end].count(0) == end - start:
        entry["data"][start:end] = fragment.data
        have[start:end] = b"\x01" * (end - start)
        entry["missing"] -= end - start
    else:
        for index in range(start, end):
            if not have[index]:
                entry["data"][index] = fragment.data[index - start]
                have[index] = 1
                entry["missing"] -= 1

    if entry["missing"] > 0:
        return None
    table.pop(key, None)
    return dtls_hello_info(fragment.msg_type, bytes(entry["data"]))


def collect_dtls_hello(
    table: BoundedStateTable, packet: Packet, msg_type: int
) -> dict[str, Any] | None:
    """Collect the DTLS hello fragments of one packet, and return the hello it completes.

    A hello that the sender splits across records or datagrams reaches no single
    datagram whole. Each fragment waits in the bounded table until the message is
    complete. The packet clock drives the age pass, because a capture replays faster
    than real time.

    Args:
        table: The table `dtls_fragment_table` returned.
        packet: The packet the caller processes.
        msg_type: The handshake type the caller reads, 1 or 2.

    Returns:
        The parsed hello on the fragment that completes the message. Returns None on
        every other packet, and for a packet that carries no DTLS fragment.
    """
    udp = innermost_layer(packet, (UDP,))
    if udp is None:
        return None
    fragments = [f for f in dtls_hello_fragments(bytes(udp.payload)) if f.msg_type == msg_type]
    if not fragments:
        return None

    table.on_packet(packet_seconds(packet))
    endpoints = packet_endpoints(packet)
    connection = (
        f"{endpoints['src']}:{endpoints['srcport']}-{endpoints['dst']}:{endpoints['dstport']}"
    )
    for fragment in fragments:
        info = add_dtls_fragment(table, connection, fragment)
        if info is not None:
            return info
    return None


def drop_dtls_fragments(table: BoundedStateTable, *connections: str) -> None:
    """Drop every incomplete message of the named connection directions from the table."""
    prefixes = tuple(f"{connection}/" for connection in connections)
    for key in [k for k in table.keys() if k.startswith(prefixes)]:
        table.pop(key, None)
