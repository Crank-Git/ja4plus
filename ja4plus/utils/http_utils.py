"""
HTTP utility functions for JA4+ fingerprinting.
"""

# This import makes every annotation a string. No annotation therefore evaluates at
# import time, and a forward reference needs no quotation mark.
from __future__ import annotations

import re
import logging
from typing import Any

from scapy.all import Raw, Packet

logger = logging.getLogger(__name__)

# The characters of a method token. RFC 9110 section 5.6.2 names the set, and it omits
# `/`, so a response line such as `HTTP/1.1 200 OK` never reads as a request line.
METHOD_TOKEN_CHARACTERS = r"!#$%&'*+\-.^_`|~0-9A-Za-z"

# The pattern reads the first two characters of any method, as `python/ja4h.py:9` does,
# and it names no method. A closed list of nine produced no JA4H value for a request that
# carries a method such as `PROPFIND`. #219 records the ruling and the `Divergence
# register` of `docs/specs/spec.md` records what it departs from.
#
# The version token holds a minor version, or it names major version 2 or 3, which carry
# no minor version. A token such as `HTTP/11` names no HTTP version, and a pattern that
# reads it as `HTTP/1` reports the version code of `HTTP/1.1`. The two requests then
# carry one fingerprint. The lookahead ends the token for that reason. #35 records both
# defects.
# The path group reads a space, because a request line carries a path that holds one.
# Frame 4 of `gre-erspan-vxlan.pcap` holds `GET /Hello Arkime HTTP/1.0`. The non-space
# group `(\S+)` read `/Hello`, and the match then needed the version token where the line
# holds `Arkime`. The request reached no JA4H value. #612 records the defect, and the Go
# port holds the same three readings below.
#
# Each separator reads a space or a horizontal tab, and never a line ending. `\s` matches
# a line feed, so the earlier pattern crossed into the second line of a payload. It read a
# request line that no line holds. The payload `SSH-2.0-OpenSSH_9.6\r\n/a HTTP/1.1\r\n` is
# such a payload, and `is_http_request` gates a JA4L measurement point.
#
# The path group reads no carriage return and no line feed, because a group of any
# character matches a bare carriage return. The path of `GET /a\rFAKE HTTP/1.1` then holds
# two lines of the payload, which the non-space group refused.
#
# The path group is lazy, so a first line that holds two version tokens reaches the
# earlier one, as the non-space group did.
#
# The path group reads neither a space nor a horizontal tab as its first character or as
# its last one, which bounds the work on a payload that matches nothing. The lazy path
# body accepts a space and the greedy separator after it accepts a space too, so the two
# overlap. A run of spaces then admits one split for each space, and a version token that
# the line almost holds makes the match retry every one of them. The cost is the square of
# the line length. `GET a` plus 16000 spaces plus `HTTPX` cost 733.85 milliseconds under a
# path group of `[^ \t\r\n][^\r\n]*?`, and it costs 0.32 milliseconds under this one,
# measured on 2026-08-15. `is_http_request` reads 8192 bytes of every TCP payload, so one
# packet paid 200 milliseconds of processor time under that form.
#
# A path that ends with a character other than a space admits one split for each such
# character, and each split reads the run of spaces after it once. The cost is the line
# length. The rule moves no match, because the greedy separator already consumed every
# space of the run, so no match ever ended the path on a space. A differential run over
# 400000 random request lines reported no disagreement between the two forms.
#
# The Go port holds `([^\r\n]+?)` and it needs no such rule, because `regexp` of Go runs a
# finite automaton and it backtracks nowhere. Python `re` backtracks, so this port states
# the rule. An atomic group would state it directly, and `(?>...)` needs Python 3.11 while
# this project supports Python 3.10.
REQUEST_LINE_PATTERN = (
    r"^([" + METHOD_TOKEN_CHARACTERS + r"]+)"
    r"[ \t]+([^ \t\r\n](?:[^\r\n]*?[^ \t\r\n])?)[ \t]+"
    r"(HTTP/(?:\d+\.\d+|[23]))(?=[ \t\r\n]|$)"
)

# A sender may end a line with the two bytes `\r\n`, or with one line feed. A parser that
# reads `\r\n` alone reads a line-feed request as one line, so it finds no header and no
# end of the header block. `tests/foxio_vectors/http-empty-useragent.pcap` holds such a
# request, and the reference holds a JA4H value for it. #193 records the defect.
LINE_ENDING_PATTERN = re.compile(r"\r\n|\n")

# The header block of an HTTP message ends with one line ending followed by another
# line ending. A line ending is the two bytes `\r\n`, or one line feed. The maintainer
# ruled the form on 2026-08-14, on `Crank-Git/ja4plus-go#298`.
#
# Two literals, `\r\n\r\n` and `\n\n`, held the rule before. Neither one matched
# `\n\r\n`, so a header block that ends that way reached no value. #614 records the
# defect. Each alternative starts with its own byte, so the pattern reads no ambiguous
# match: `\r` starts `\r\n` alone, and a line feed starts itself.
HEADER_BLOCK_TERMINATOR_PATTERN = re.compile(rb"(?:\r\n|\n)(?:\r\n|\n)")


def split_http_lines(text: str) -> list[str]:
    """Return the lines of an HTTP message head.

    Args:
        text: The head of an HTTP message, as text.

    Returns:
        The lines in wire order. A line ends with the two bytes `\\r\\n`, or with one
        line feed.
    """
    return LINE_ENDING_PATTERN.split(text)


def header_block_end(data: bytes) -> int | None:
    """Return the offset of the first byte after the header block of an HTTP message.

    Args:
        data: The bytes the caller holds.

    Returns:
        The offset past the first header block terminator, or None when the bytes hold
        no complete header block.
    """
    match = HEADER_BLOCK_TERMINATOR_PATTERN.search(data)
    if match is None:
        return None
    return match.end()


def parse_http_request(data: bytes | str) -> dict[str, Any] | None:
    """
    Parse an HTTP request from raw data.

    Args:
        data: Raw bytes containing an HTTP request

    Returns:
        Dictionary with HTTP request details or None if not an HTTP request
    """
    if not data:
        return None

    try:
        # Convert bytes to string if needed
        if isinstance(data, bytes):
            data_str = data.decode("utf-8", errors="ignore")
        else:
            data_str = data

        # Split into lines
        lines = split_http_lines(data_str)
        if not lines:
            return None

        # The three parse paths read one request-line pattern, so the three read one
        # method list and one version list. The list of methods is open. #219 records
        # the ruling.
        request_line_match = re.match(REQUEST_LINE_PATTERN, lines[0])
        if not request_line_match:
            return None

        method = request_line_match.group(1).upper()
        path = request_line_match.group(2)
        version = request_line_match.group(3)

        # Parse headers
        headers = {}
        for i in range(1, len(lines)):
            line = lines[i]
            if not line or line == "":
                break

            if ":" not in line:
                continue

            header_parts = line.split(":", 1)
            if len(header_parts) != 2:
                continue

            header_name = header_parts[0].strip().lower()
            header_value = header_parts[1].strip()

            headers[header_name] = header_value

        # Extract cookies. The two lists hold the wire order and keep every occurrence
        # of a repeated cookie name, which the dictionary drops. #35 records the defect.
        cookies = {}
        cookie_fields = []
        cookie_values = []
        if "cookie" in headers:
            cookie_str = headers["cookie"]
            cookie_pairs = cookie_str.split(";")
            for pair in cookie_pairs:
                if "=" in pair:
                    cookie_parts = pair.split("=", 1)
                    if len(cookie_parts) == 2:
                        cookie_name = cookie_parts[0].strip()
                        cookie_value = cookie_parts[1].strip()
                        cookies[cookie_name] = cookie_value
                        cookie_fields.append(cookie_name)
                        cookie_values.append(cookie_value)

        return {
            "method": method,
            "path": path,
            "version": version,
            "headers": headers,
            "cookies": cookies,
            "cookie_fields": cookie_fields,
            "cookie_values": cookie_values,
        }
    except (ValueError, TypeError, UnicodeDecodeError) as e:
        logger.debug(f"Not an HTTP request: {e}")
        return None


HTTP_METHOD_TOKENS = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
)

# The count of leading bytes that hold a request line. The request-line test below reads
# no more, because `ja4h.py:142` calls it for every stream buffer and a stream buffer grows
# to 1048576 bytes. A decode of the whole buffer would cost that much work for each
# packet of every stream that carries no HTTP. The bound is the request-line limit that
# common servers apply.
REQUEST_LINE_LIMIT = 8192


def is_http_request(data: bytes | str) -> bool:
    """
    Check if the data appears to be an HTTP request.

    Args:
        data: Raw bytes or string to check

    Returns:
        True if the data appears to be an HTTP request, False otherwise
    """
    if isinstance(data, str):
        data = data.encode("utf-8", errors="ignore")

    for method in HTTP_METHOD_TOKENS:
        if data.startswith(method):
            return True

    # A method the nine tokens omit reaches this line, and the buffer must then hold a
    # whole request line. The nine-token test admits `GET ` on its own, and a wider test
    # of the same shape would admit an SSH banner, which starts with method characters
    # and one space. A payload it admits by mistake starts a JA4H request. #219 records the ruling.
    text = data[:REQUEST_LINE_LIMIT].decode("utf-8", errors="ignore")
    return re.match(REQUEST_LINE_PATTERN, text) is not None


def can_become_http_request(data: bytes | str) -> bool:
    """Report whether a later byte can make the buffer an HTTP request.

    A caller holds a buffer that grows one TCP segment at a time. The buffer is the
    start of an HTTP request while it is a prefix of a method token.

    Args:
        data: The bytes the buffer holds, or the same text as a string.

    Returns:
        True when the buffer is an HTTP request, or when it is the start of one. False
        when no later byte can make it one.
    """
    if isinstance(data, str):
        data = data.encode("utf-8", errors="ignore")

    if not data:
        return True

    for method in HTTP_METHOD_TOKENS:
        if data.startswith(method) or method.startswith(data):
            return True

    return False


def extract_http_info(packet: Packet) -> dict[str, Any] | None:
    """Extract HTTP information from a packet"""
    if Raw not in packet:
        return None

    try:
        data = bytes(packet[Raw]).decode("utf-8", errors="ignore")

        # Check if this is an HTTP request
        request_line_match = re.match(REQUEST_LINE_PATTERN, data)
        if not request_line_match:
            return None

        method = request_line_match.group(1)
        path = request_line_match.group(2)
        version = request_line_match.group(3)

        # Parse headers
        headers = {}
        header_names = []
        lines = split_http_lines(data)

        for line in lines[1:]:  # Skip request line
            if not line or line.isspace():
                break  # End of headers

            header_match = re.match(r"^([^:]+):\s*(.*)$", line)
            if header_match:
                name = header_match.group(1).strip()
                value = header_match.group(2).strip()
                headers[name.lower()] = value
                header_names.append(name)

        # Extract cookies
        cookies = {}
        cookie_fields = []
        cookie_values = []

        if "cookie" in headers:
            cookie_str = headers["cookie"]
            cookie_pairs = cookie_str.split(";")

            for pair in cookie_pairs:
                if "=" in pair:
                    name, value = pair.split("=", 1)
                    name = name.strip()
                    value = value.strip()
                    cookies[name] = value
                    cookie_fields.append(name)
                    cookie_values.append(value)

        # Extract language
        language = headers.get("accept-language", "")

        # Extract referer
        referer = headers.get("referer", "")

        return {
            "method": method,
            "path": path,
            "version": version,
            "headers": header_names,
            "cookies": cookies,
            "cookie_fields": cookie_fields,
            "cookie_values": cookie_values,
            "language": language,
            "referer": referer,
        }

    except (ValueError, TypeError, UnicodeDecodeError) as e:
        logger.debug(f"Packet does not contain HTTP data: {e}")
        return None


# The method code of JA4H field a1 for each method the dissector names. The maintainer
# ruled on 2026-12-01, on Crank-Git/ja4plus-go#906 for both repositories, that ja4plus
# follows this table. It is a verbatim copy of `wireshark/source/packet-ja4.c:1106-1151`
# at FoxIO `aaf2113`. Two methods share a code: `PRI` and `PURGE` both write `pr`. Keys are
# upper case, because the dissector matches without regard to case (`:1157-1164`).
METHOD_CODES: dict[str, str] = {
    "ACL": "ac",
    "BASELINE-CONTROL": "ba",
    "BIND": "bi",
    "CHECKIN": "cn",
    "CHECKOUT": "ct",
    "CONNECT": "co",
    "COPY": "cy",
    "DELETE": "de",
    "GET": "ge",
    "HEAD": "he",
    "LABEL": "la",
    "LINK": "li",
    "LOCK": "lo",
    "MERGE": "me",
    "MKACTIVITY": "ma",
    "MKCALENDAR": "mc",
    "MKCOL": "ml",
    "MKREDIRECTREF": "mr",
    "MKWORKSPACE": "mw",
    "MOVE": "mo",
    "M-SEARCH": "ms",
    "NOTIFY": "no",
    "OPTIONS": "op",
    "PATCH": "pa",
    "POST": "po",
    "PRI": "pr",
    "PROPFIND": "pf",
    "PROPPATCH": "pp",
    "PURGE": "pr",
    "PUT": "pu",
    "REBIND": "rb",
    "REPORT": "rp",
    "SEARCH": "se",
    "SUBSCRIBE": "su",
    "TRACE": "tr",
    "UNBIND": "ub",
    "UNCHECKOUT": "uc",
    "UNLINK": "ui",
    "UNLOCK": "uo",
    "UNSUBSCRIBE": "un",
    "UPDATE": "up",
    "UPDATEREDIRECTREF": "ur",
    "VERSION-CONTROL": "ve",
}

# The code of a method outside the table, as `wireshark/source/packet-ja4.c:1160` writes it.
UNKNOWN_METHOD_CODE = "00"


def method_code(method: str) -> str:
    """Return the two-character JA4H code of a request method.

    Args:
        method: The request method as the request line holds it.

    Returns:
        The code of the dissector table, matched without regard to case, or `00` for a
        method outside the table.
    """
    # `str.upper` folds a non-ASCII letter such as `ſ` to `S`, and `g_ascii_strcasecmp`
    # folds ASCII letters alone.
    if not method.isascii():
        return UNKNOWN_METHOD_CODE
    return METHOD_CODES.get(method.upper(), UNKNOWN_METHOD_CODE)
