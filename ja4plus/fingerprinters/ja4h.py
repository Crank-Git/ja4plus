"""
JA4H HTTP Request Fingerprinting implementation.

JA4H fingerprints HTTP requests based on:
1. HTTP method, version, cookie flag, referer flag, header count, and language
2. Headers hash in the order they appear
3. Sorted cookie field names hash
4. Sorted cookie fields + values hash
"""

# This import makes every annotation a string. No annotation therefore evaluates at
# import time, and a forward reference needs no quotation mark.
from __future__ import annotations

import hashlib
import logging
from typing import Any

from scapy.all import TCP, Raw, Packet

from ja4plus.utils.http_utils import (
    REQUEST_LINE_PATTERN,
    can_become_http_request,
    extract_http_info,
    header_block_end,
    is_http_request,
    split_http_lines,
)
from ja4plus.utils.tcp_stream import SEQUENCE_MASK, TCPStreamReassembler, sequence_before
from ja4plus.utils.packet_utils import get_ip_layer, packet_endpoints, packet_seconds
from ja4plus.utils.state_table import DEFAULT_EVICTION_INTERVAL, BoundedStateTable
from ja4plus.fingerprinters.base import BaseFingerprinter

logger = logging.getLogger(__name__)


def _http_version_to_str(version: str | None) -> str:
    """Map an HTTP version string to a JA4H 2-char code per FoxIO PR #288.

    HTTP/1.0 -> '10', HTTP/1.1 -> '11', HTTP/2 -> '20', HTTP/3 -> '30'.
    Falls back to digits-only stripped of dots for unknown versions, padded
    to length 2 with trailing zeros so the result fits the fixed format.
    """
    if not version:
        return "11"
    v = version.replace("HTTP/", "").strip()
    # Normalize: HTTP/2 and HTTP/3 are version strings without the minor
    # part; map them to 20 / 30 explicitly.
    if v == "2" or v == "2.0":
        return "20"
    if v == "3" or v == "3.0":
        return "30"
    digits = v.replace(".", "")
    if len(digits) >= 2:
        return digits[:2]
    if len(digits) == 1:
        return digits + "0"
    return "11"


class JA4HFingerprinter(BaseFingerprinter):
    """
    JA4H HTTP Fingerprinting implementation.

    Supports HTTP requests spanning multiple TCP segments via
    stream reassembly.

    Every entry of ``get_fingerprints()`` carries ``raw``, the FoxIO `JA4H_r` value, and
    ``raw_original_order``, the FoxIO `JA4H_ro` value. ``last_raw`` and
    ``last_raw_original_order`` hold the two values of the most recent request.

    The FoxIO per-stream expected-output files publish `JA4H_ro` alone. The per-packet
    files of the Wireshark dissector publish both keys, and
    `tests/foxio_vectors/wireshark_expected/` holds 62 of each. #600 records the
    measurement that removed the earlier claim that FoxIO publishes no `JA4H_r` key.
    """

    def __init__(self, thread_safe: bool = True) -> None:
        super().__init__(thread_safe=thread_safe)
        self.reassembler = TCPStreamReassembler(max_streams=100)
        self.last_raw: str | None = None
        self.last_raw_original_order: str | None = None
        self.unusable_base = self._stream_shadow_table()
        # The base code ran the age pass of this one table on each packet, and the
        # table holds 100 entries at most, so the pass keeps that schedule.
        self.consumed_seq = self._stream_shadow_table(eviction_interval=1)

    def _stream_shadow_table(
        self, eviction_interval: int = DEFAULT_EVICTION_INTERVAL
    ) -> BoundedStateTable:
        """Return one bounded table that holds one entry for each live stream.

        The two bounds read the reassembler, so one number bounds the stream and the
        state that describes it.

        Args:
            eviction_interval: The count of packets between two age passes.

        Returns:
            A `BoundedStateTable` whose bounds match the reassembler.
        """
        return BoundedStateTable(
            max_connections=self.reassembler.max_streams,
            max_connection_age=self.reassembler.max_stream_age,
            eviction_interval=eviction_interval,
        )

    def process_packet(self, packet: Packet) -> str | None:
        """
        Process a packet and extract JA4H fingerprint if applicable.

        Accumulates TCP stream data and attempts HTTP parsing on each
        new segment.
        """
        with self._lock:
            if not (packet.haslayer(TCP) and packet.haslayer(Raw)):
                return None

            # The two tables age against the capture clock, so every packet announces its
            # own timestamp. A table that reads the wall clock evicts state a replay needs.
            now = packet_seconds(packet)
            self.consumed_seq.on_packet(now)
            self.unusable_base.on_packet(now)

            ip_layer = get_ip_layer(packet)
            if ip_layer is None:
                return None

            tcp = packet[TCP]
            raw_data = bytes(packet[Raw])

            stream_key = f"{ip_layer.src}:{tcp.sport}-{ip_layer.dst}:{tcp.dport}"
            seq = tcp.seq if hasattr(tcp, "seq") else 0

            if self._segment_carries_no_new_request(stream_key, seq, len(raw_data)):
                return None

            self.reassembler.add_segment(stream_key, seq, raw_data, now)
            stream_data = self.reassembler.get_stream(stream_key)

            # Try to parse HTTP from reassembled stream
            if not is_http_request(stream_data):
                self._drop_an_unusable_stream(stream_key, stream_data)
                # Also try the single packet (backward compat)
                http_info = extract_http_info(packet)
                if not http_info:
                    return None
                fingerprint = _generate_ja4h_from_info(http_info)
                if fingerprint:
                    self._record(fingerprint, http_info, packet)
                    return fingerprint
                return None

            header_end = header_block_end(stream_data)
            if header_end is None:
                return None

            http_info = _extract_http_info_from_bytes(stream_data)
            fingerprint = _generate_ja4h_from_info(http_info) if http_info else None
            # The second test reaches no packet that the first test lets through, because
            # the ternary above produces None for every falsy `http_info`. It states that
            # link for the type checker, and it changes no result.
            if fingerprint is None or http_info is None:
                # The buffer holds a complete header block, so no later byte changes this
                # parse. A buffer that stays makes every later packet of the connection
                # read the whole buffer again, and the buffer grows to `max_stream_bytes`.
                # #190 measures 420036 bytes over 300 packets.
                self._drop_a_stream_whose_base_holds(stream_key)
                return None

            self._record(fingerprint, http_info, packet)
            self._remember_the_consumed_request(stream_key, len(stream_data))
            self.reassembler.remove_stream(stream_key)
            self.unusable_base.pop(stream_key, None)
            return fingerprint

    def _remember_the_consumed_request(self, stream_key: str, length: int) -> None:
        """Store the sequence range this stream read to produce its value.

        The reassembler drops the stream after a value, so a retransmitted segment
        rebuilds the same request and produces a second value. The reference holds one
        value for one request, and this range tells the two apart. #193 records the
        defect.

        The range ends after the whole buffer, and not after the header block. A request
        that carries a body reaches the fingerprinter in a segment that ends past the
        header block, so a range that ends at the header block leaves that segment
        outside itself, and the retransmission produces a second value.

        Args:
            stream_key: The key of the stream in the reassembler.
            length: The count of contiguous bytes the stream held.
        """
        base = self.reassembler.base_seq(stream_key)
        if base is None:
            return
        # The table holds the entry count and the entry age, so the entry carries the
        # sequence range alone.
        self.consumed_seq[stream_key] = (base, (base + length) & SEQUENCE_MASK)

    def _segment_carries_no_new_request(self, stream_key: str, seq: int, length: int) -> bool:
        """Report whether the stream already produced a value for these bytes.

        Args:
            stream_key: The key of the stream in the reassembler.
            seq: The 32-bit sequence number of the first byte of the segment.
            length: The count of payload bytes the segment carries.

        Returns:
            True when the segment lies inside the sequence range of a request that
            already produced a value. The comparison holds across a wrap of the 32-bit
            sequence number.
        """
        entry = self.consumed_seq.get(stream_key)
        if entry is None:
            return False
        start, consumed = entry
        if sequence_before(seq, start):
            # A second connection reuses the address pair and the port pair, and it
            # starts at its own initial sequence number. That number sits below the
            # stored one about half the time, so a rule that reads the end alone loses
            # the first request of the second connection. A retransmission repeats bytes
            # the request carried, so it starts at or after the request.
            del self.consumed_seq[stream_key]
            return False
        return not sequence_before(consumed, (seq + length) & SEQUENCE_MASK)

    def _drop_an_unusable_stream(self, stream_key: str, stream_data: bytes) -> None:
        """Remove a stream whose buffer no later segment turns into an HTTP request.

        A segment that arrives out of order puts the middle of a request at the start of
        the buffer, and that buffer starts no HTTP request. The missing head lowers the
        base sequence number when it arrives, so the removal waits for one further packet
        that leaves the base sequence number where it was.

        Args:
            stream_key: The key of the stream in the reassembler.
            stream_data: The contiguous bytes of the stream.
        """
        if stream_key not in self.reassembler.streams:
            return

        if can_become_http_request(stream_data):
            self.unusable_base.pop(stream_key, None)
            return

        self._drop_a_stream_whose_base_holds(stream_key)

    def _drop_a_stream_whose_base_holds(self, stream_key: str) -> None:
        """Remove the stream once a second packet leaves its base sequence number alone.

        The caller states that no later byte turns this buffer into a value. A segment
        that arrives out of order puts the middle of a request at the start of the
        buffer, and the missing head lowers the base sequence number when it arrives. The
        removal waits for one further packet for that reason, and the wait keeps the
        value of a request whose head arrives late.

        Args:
            stream_key: The key of the stream in the reassembler.
        """
        if stream_key not in self.reassembler.streams:
            return

        base = self.reassembler.base_seq(stream_key)
        if stream_key in self.unusable_base and self.unusable_base[stream_key] == base:
            # Nothing else reads this buffer. A buffer that stays holds memory for the
            # life of the capture.
            self.reassembler.remove_stream(stream_key)
            self.unusable_base.pop(stream_key, None)
            return

        # The table holds the entry count and the entry age, and it evicts the least
        # recently read entry on its own.
        self.unusable_base[stream_key] = base

    def _record(self, fingerprint: str, http_info: dict[str, Any], packet: Packet) -> None:
        """Append one JA4H result, with the two raw forms beside the hash."""
        raw = _generate_ja4h_raw_sorted_from_info(http_info)
        raw_original_order = _generate_ja4h_raw_from_info(http_info)
        self.last_raw = raw
        self.last_raw_original_order = raw_original_order
        entry: dict[str, Any] = {
            "fingerprint": fingerprint,
            "raw": raw,
            "raw_original_order": raw_original_order,
        }
        entry.update(packet_endpoints(packet))
        self.fingerprints.append(entry)

    def reset(self) -> None:
        with self._lock:
            super().reset()
            self.reassembler = TCPStreamReassembler(max_streams=100)
            self.last_raw = None
            self.last_raw_original_order = None
            self.unusable_base = self._stream_shadow_table()
            # The base code ran the age pass of this one table on each packet, and the
            # table holds 100 entries at most, so the pass keeps that schedule.
            self.consumed_seq = self._stream_shadow_table(eviction_interval=1)

    def cleanup_connection(
        self, src_ip: str, src_port: int, dst_ip: str, dst_port: int, proto: str
    ) -> None:
        """Remove TCP stream buffer for the given connection."""
        with self._lock:
            stream_key = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}"
            self.reassembler.remove_stream(stream_key)
            # Also try reverse direction
            rev_key = f"{dst_ip}:{dst_port}-{src_ip}:{src_port}"
            self.reassembler.remove_stream(rev_key)
            self.unusable_base.pop(stream_key, None)
            self.unusable_base.pop(rev_key, None)
            self.consumed_seq.pop(stream_key, None)
            self.consumed_seq.pop(rev_key, None)


def _extract_http_info_from_bytes(data: bytes) -> dict[str, Any] | None:
    """Extract HTTP info from raw bytes, preserving original header name casing.

    Mirrors extract_http_info() but operates on a bytes buffer instead of a
    Scapy packet, so it works on reassembled TCP stream data.
    """
    import re

    if not data:
        return None
    try:
        text = data.decode("utf-8", errors="ignore")
        # The stream path and the packet path read one pattern, so the two report one
        # version for one request line.
        request_line_match = re.match(REQUEST_LINE_PATTERN, text)
        if not request_line_match:
            return None

        method = request_line_match.group(1)
        path = request_line_match.group(2)
        version = request_line_match.group(3)

        headers: dict[str, str] = {}
        header_names: list[str] = []
        lines = split_http_lines(text)

        for line in lines[1:]:
            if not line or line.isspace():
                break
            header_match = re.match(r"^([^:]+):\s*(.*)$", line)
            if header_match:
                name = header_match.group(1).strip()
                value = header_match.group(2).strip()
                headers[name.lower()] = value
                header_names.append(name)

        cookies: dict[str, str] = {}
        cookie_fields: list[str] = []
        cookie_values: list[str] = []
        if "cookie" in headers:
            for pair in headers["cookie"].split(";"):
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    k, v = k.strip(), v.strip()
                    cookies[k] = v
                    cookie_fields.append(k)
                    cookie_values.append(v)

        return {
            "method": method,
            "path": path,
            "version": version,
            "headers": header_names,
            "cookies": cookies,
            "cookie_fields": cookie_fields,
            "cookie_values": cookie_values,
            "language": headers.get("accept-language", ""),
            "referer": headers.get("referer", ""),
        }
    except (ValueError, TypeError, UnicodeDecodeError) as e:
        logger.debug(f"Could not parse HTTP from stream bytes: {e}")
        return None


def _convert_parsed_to_extract_format(parsed: dict[str, Any]) -> dict[str, Any]:
    """Convert parse_http_request output to extract_http_info format."""
    headers = parsed.get("headers", {})
    header_names = list(headers.keys())
    cookies = parsed.get("cookies", {})

    return {
        "method": parsed.get("method", ""),
        "path": parsed.get("path", ""),
        "version": parsed.get("version", ""),
        "headers": header_names,
        "cookies": cookies,
        # The keys of the dictionary drop a repeated cookie name. The parser reports the
        # two lists for that reason. #35 records the defect.
        "cookie_fields": parsed.get("cookie_fields", []),
        "cookie_values": parsed.get("cookie_values", []),
        "language": headers.get("accept-language", ""),
        "referer": headers.get("referer", ""),
    }


def _ja4h_part_a(http_info: dict[str, Any]) -> str:
    """Return the first section of a JA4H fingerprint.

    Args:
        http_info: A parsed HTTP request.

    Returns:
        The 12-character section that names the method, the version, the cookie flag,
        the referer flag, the header count and the language.
    """
    method = http_info.get("method", "").lower()
    version_str = _http_version_to_str(http_info.get("version", ""))

    # Field a3 and field a4 read the header, and neither reads the header value. A
    # Cookie header whose value holds no `=` still writes `c`, and a Referer header that
    # carries an empty value still writes `r`. All three FoxIO references read the
    # header: `rust/ja4/src/http.rs:83`, `wireshark/source/packet-ja4.c:1165` and
    # `python/ja4h.py:18`. #219 records the two defects.
    header_names = [name.lower() for name in http_info.get("headers", [])]
    has_cookie = "c" if "cookie" in header_names else "n"
    has_referer = "r" if "referer" in header_names else "n"

    # Field a5 counts the list part b hashes, so no header name reaches one and not the
    # other. The count read the whole header list, and part b drops a name that is empty
    # and a pseudo-header, so a header named with a space raised the count by one and
    # changed no hash. #219 records the defect.
    header_count = min(len(_ja4h_header_names(http_info)), 99)
    header_count_str = f"{header_count:02d}"

    lang_code = _ja4h_language_code(http_info.get("language", ""))

    return f"{method[:2]}{version_str}{has_cookie}{has_referer}{header_count_str}{lang_code}"


def _ja4h_language_code(language: str) -> str:
    """Return the four-character language code of JA4H part a.

    The loop follows `decode_http_lang` of the FoxIO dissector at commit aaf21130. It
    reads the first language tag byte by byte. It skips ASCII whitespace and `-`, writes
    a letter in lower case, and writes every other byte as two hex digits. It stops at
    `,`, at `;`, or once four characters stand. The result is padded with `0` and cut
    to four characters. The C code reads bytes, so a non-ASCII character writes the hex
    of its UTF-8 bytes.
    """
    out: list[str] = []
    for byte in language.encode("utf-8"):
        if byte in (0x2C, 0x3B) or len(out) >= 4:
            break
        if byte in b" \t\n\v\f\r-":
            continue
        if 0x41 <= byte <= 0x5A or 0x61 <= byte <= 0x7A:
            out.append(chr(byte | 0x20))
        else:
            out.extend(f"{byte:02x}")
    return "".join(out[:4]).ljust(4, "0")


def _ja4h_header_names(http_info: dict[str, Any]) -> list[str]:
    """Return the header names that the second section of a JA4H fingerprint holds.

    The hashed form and the raw form read one list, so the raw form explains the hash.

    Args:
        http_info: A parsed HTTP request.

    Returns:
        The header names in wire order. The list drops the Cookie header and the Referer
        header, because the first section already reports both, and it drops an HTTP/2
        pseudo-header, because the reference lists none.
    """
    return [
        h
        for h in http_info.get("headers", [])
        if h and not h.startswith(":") and h.lower() != "cookie" and h.lower() != "referer"
    ]


def _ja4h_cookie_pairs(http_info: dict[str, Any]) -> list[tuple[str, str]]:
    """Return the cookies of a request as one ordered list of pairs.

    Every section that reports a cookie reads this list, so the cookie-name hash, the
    cookie-value hash and the raw form describe one cookie set.

    Args:
        http_info: A parsed HTTP request.

    Returns:
        The `(name, value)` pairs in wire order. A repeated cookie name holds one pair
        for each occurrence, because HTTP permits a repeated cookie name.
    """
    names = http_info.get("cookie_fields", [])
    values = http_info.get("cookie_values", [])
    return list(zip(names, values))


def _ja4h_sorted_cookie_strings(http_info: dict[str, Any]) -> tuple[str, str]:
    """Return the sorted cookie name list and the sorted cookie pair list of a request.

    The base value hashes both strings, and the sorted raw form writes both strings. One
    function builds them, so no second copy of this order lets the two forms disagree.

    Both lists sort by the cookie name. The FoxIO Python reference sorts the pair list by
    the name alone, and the Wireshark dissector writes the pair list in the name order too.
    The sort is stable, so two cookies that carry one name keep their wire order.

    Args:
        http_info: A parsed HTTP request.

    Returns:
        The comma-separated name list and the comma-separated `name=value` list, each in
        the cookie-name order. Each one is empty when the request holds no cookie.
    """
    # A dictionary drops a repeated cookie name, which HTTP permits, and the two strings
    # then describe different cookie sets. #35 records the defect.
    cookie_pairs = _ja4h_cookie_pairs(http_info)
    names = ",".join(sorted(name for name, _ in cookie_pairs))
    ordered = sorted(cookie_pairs, key=lambda pair: pair[0])
    pairs = ",".join(f"{name}={value}" for name, value in ordered)
    return names, pairs


def _ja4h_raw_prefix(http_info: dict[str, Any]) -> str:
    """Return the part of a JA4H raw form that the two raw forms share.

    The form is `<part a>_<header names>_`. The cookie order is the one thing that
    separates `JA4H_r` from `JA4H_ro`, so one function builds everything before it.

    Args:
        http_info: A parsed HTTP request.

    Returns:
        The first section, the header names in wire order, and one underscore.
    """
    return f"{_ja4h_part_a(http_info)}_{','.join(_ja4h_header_names(http_info))}_"


def _generate_ja4h_from_info(http_info: dict[str, Any] | None) -> str | None:
    """Generate JA4H from an http_info dict."""
    if not http_info:
        return None

    try:
        part_a = _ja4h_part_a(http_info)

        # Part b is the SHA-256 of the joined header names, truncated to 12 hexadecimal
        # characters. An empty header list hashes, so part b reads `e3b0c44298fc` and it
        # writes no zero sentinel. R12 of `docs/specs/foxio/JA4H.md` is a rank 1 image
        # rule, and it names no sentinel. R17 of that page confines the sentinel to part c
        # and part d. R19 holds the ruling of 2026-08-14, and #612 is the reversal path.
        headers_str = ",".join(_ja4h_header_names(http_info))
        part_b = hashlib.sha256(headers_str.encode()).hexdigest()[:12]

        # Part c and part d hash the two strings the sorted raw form writes, so the raw
        # form is the pre-image of the hash.
        cookie_fields_str, cookie_values_str = _ja4h_sorted_cookie_strings(http_info)
        part_c = (
            hashlib.sha256(cookie_fields_str.encode()).hexdigest()[:12]
            if cookie_fields_str
            else "000000000000"
        )
        part_d = (
            hashlib.sha256(cookie_values_str.encode()).hexdigest()[:12]
            if cookie_values_str
            else "000000000000"
        )

        return f"{part_a}_{part_b}_{part_c}_{part_d}"

    except (ValueError, TypeError, IndexError, KeyError, AttributeError) as e:
        logger.debug(f"Packet does not contain JA4H data: {e}")
        return None


def _generate_ja4h_raw_from_info(http_info: dict[str, Any] | None) -> str | None:
    """Return the JA4H raw original-order form of an http_info dict.

    The form is `<part a>_<header names>_<cookie names>_<cookie pairs>`. Each list holds
    the wire order, which is what makes the value the original-order form. A request that
    carries no cookie ends after the header names and one underscore, as the FoxIO
    reference writes it.

    Args:
        http_info: A parsed HTTP request.

    Returns:
        The FoxIO `JA4H_ro` value, or None when the request is unreadable.
    """
    if not http_info:
        return None

    try:
        raw = _ja4h_raw_prefix(http_info)

        cookie_pairs = _ja4h_cookie_pairs(http_info)
        if cookie_pairs:
            names_str = ",".join(name for name, _ in cookie_pairs)
            pairs_str = ",".join(f"{k}={v}" for k, v in cookie_pairs)
            raw += f"{names_str}_{pairs_str}"

        return raw

    except (ValueError, TypeError, IndexError, KeyError, AttributeError) as e:
        logger.debug(f"Packet does not contain JA4H data: {e}")
        return None


def _generate_ja4h_raw_sorted_from_info(http_info: dict[str, Any] | None) -> str | None:
    """Return the JA4H sorted raw form of an http_info dict.

    The form is `<part a>_<header names>_<sorted cookie names>_<sorted cookie pairs>`. The
    header names hold the wire order, and both cookie lists sort by the cookie name. That
    cookie order is the one thing that separates this value from `raw_original_order`.

    The base value hashes the same two cookie strings, so this form is the pre-image of
    part c and of part d.

    A request that carries no cookie ends after the header names and one underscore, which
    is the shape `_generate_ja4h_raw_from_info` carries. The FoxIO Python reference appends
    the two cookie fields only when the request holds a cookie, and the Wireshark dissector
    writes two trailing underscores. `Crank-Git/ja4plus-go#285` holds that reference split,
    and the maintainer rules it. This function follows the wire-order form, so one ruling
    moves both.

    Args:
        http_info: A parsed HTTP request.

    Returns:
        The FoxIO `JA4H_r` value, or None when the request is unreadable.
    """
    if not http_info:
        return None

    try:
        raw = _ja4h_raw_prefix(http_info)

        # The condition reads the pair list, and it reads neither string. A cookie whose
        # name is empty builds an empty name string, and the two raw forms must still end
        # the same way.
        if _ja4h_cookie_pairs(http_info):
            names_str, pairs_str = _ja4h_sorted_cookie_strings(http_info)
            raw += f"{names_str}_{pairs_str}"

        return raw

    except (ValueError, TypeError, IndexError, KeyError, AttributeError) as e:
        logger.debug(f"Packet does not contain JA4H data: {e}")
        return None


def generate_ja4h(packet: Packet) -> str | None:
    """
    Generate JA4H fingerprint from HTTP request.

    Args:
        packet: An HTTP request packet

    Returns:
        JA4H fingerprint string if successful, None otherwise
    """
    http_info = extract_http_info(packet)
    if not http_info:
        return None
    return _generate_ja4h_from_info(http_info)
