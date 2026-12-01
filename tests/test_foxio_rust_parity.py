"""Compare ja4plus against the FoxIO Rust implementation on the streams Python omits.

The FoxIO project ships three implementations. The Python one writes
`python/test/testdata/<capture>.json`, and the conformance suite compares against that
file. The Rust one writes `rust/ja4/src/snapshots/ja4__insta@<capture>.snap`.

The two disagree. The FoxIO Python implementation reads no QUIC handshake, and it reads
no TLS on a port it does not know. The FoxIO Rust implementation reads both. Issue #138
names the streams that difference produces, and this module holds the measurement that
settles it: on every such stream, ja4plus produces the value the Rust snapshot holds.

The measurement is the proof `.claude/rules/conformance.md` requires. A reading of the
FoxIO source is not proof, so the snapshots are committed and the suite compares them.
"""

import hashlib
import json
import logging
from collections import Counter
from pathlib import Path
from typing import NamedTuple

import pytest

from tests.conformance_index import index_produced, stream_identity
from tests.foxio_deviations import load_register, lookup, occurrence_key, value_key

logger = logging.getLogger(__name__)

# The register of known deviations. The module reads it once, at collection.
DEVIATIONS = load_register()


def _deviation_marks(key):
    """Return the marks one case carries, given its register key.

    A registered case carries `xfail(strict=True)`, so it reports as `xfailed` while it
    fails and fails the suite the moment it passes.

    Args:
        key: A key that `value_key` or `occurrence_key` builds.

    Returns:
        A tuple of pytest marks. The tuple is empty when the register holds no entry.
    """
    deviation = lookup(DEVIATIONS, RECORD_PREFIX + key)
    if deviation is None:
        return ()
    return (pytest.mark.xfail(reason=deviation.reason(), strict=True),)


VECTORS_DIR = Path(__file__).parent / "foxio_vectors"
RUST_DIR = VECTORS_DIR / "rust_expected"
RUST_SNAPSHOT_NAME = "ja4__insta@{capture}.snap"

# The captures issue #138 names, plus the two the register names under the same cause.
# Each one holds at least one stream that the FoxIO Python file omits and the FoxIO Rust
# snapshot holds.
DIVERGENT_CAPTURES = (
    "browsers-x509.pcapng",
    "chrome-cloudflare-quic-with-secrets.pcapng",
    "https-connect.pcap",
    "latest.pcapng",
    "quic-tls-handshake.pcapng",
    "quic-with-several-tls-frames.pcapng",
    "ssh2.pcapng",
    "tls-handshake.pcapng",
    "tls-sni.pcapng",
    "tls3.pcapng",
)

# The capture whose local Rust snapshot holds a JA4T value and no handshake value. One
# packet of it holds three address layers, and the two FoxIO references read different
# ones. #242 owns the stream identity, and `SNAPSHOT_ADDRESS_ALIASES` below records it.
TUNNELED_CAPTURE = "gre-erspan-vxlan.pcap"

# The captures whose local Rust snapshot holds a JA4T value and no handshake value. The
# snapshot names no JA4 value and no JA4S value. The FoxIO Python file holds both JA4L
# values of the one stream. `handshake_cases` therefore returns nothing for such a
# capture, and the #138 rule reaches none of it. `DIVERGENT_CAPTURES` holds none of them,
# and the JA4T cases below are the whole comparison.
TCP_ONLY_CAPTURES = (TUNNELED_CAPTURE,)

# Every capture whose local Rust snapshot this module reads.
SNAPSHOT_CAPTURES = DIVERGENT_CAPTURES + TCP_ONLY_CAPTURES

# The two identities of the one stream of `gre-erspan-vxlan.pcap`. The inner pair is the
# pair the Rust snapshot names, and the outer pair is the pair ja4plus and the FoxIO
# Python file name. Both ports come from the inner layer, and the two references agree on
# them.
TUNNEL_INNER_IDENTITY = stream_identity("10.16.27.12", "65174", "10.16.27.131", "80")
TUNNEL_OUTER_IDENTITY = stream_identity("100.20.9.2", "65174", "100.20.9.1", "80")

# The stream identity ja4plus produces, for each stream a Rust snapshot names by another
# address pair. A tunneled capture carries several address layers, and the two FoxIO
# references read different ones: `python/test/testdata/gre-erspan-vxlan.pcap.json` names
# the outer pair `100.20.9.2` and `100.20.9.1`, and the Rust snapshot names the inner pair
# `10.16.27.12` and `10.16.27.131`. ja4plus reads the outer pair, so no case reached this
# snapshot before #242.
#
# The map holds both addresses and both ports of both pairs. A looser identity, such as
# the port pair alone, would match every stream on ports 65174 and 80, and `ssh2.pcapng`
# alone holds 19 JA4T streams. A wrong address here finds no entry, so the case reports
# `ja4plus=<none>` and fails.
SNAPSHOT_ADDRESS_ALIASES = {TUNNEL_INNER_IDENTITY: TUNNEL_OUTER_IDENTITY}

# The streams on which the server coalesces the ServerHello, the Certificate and the
# ServerHelloDone into one handshake record that spans several TCP segments. The FoxIO
# Python file omits the JA4S value of every one, and the FoxIO Rust snapshot holds it.
# Issue #151 names the first three, and the one reader change settles all six.
COALESCED_RECORD_STREAMS = (
    ("ssh2.pcapng", "172.16.225.48", "57374", "52.178.17.3", "t120300_c030_09f674154ab3"),
    ("ssh2.pcapng", "172.16.225.48", "57375", "204.79.197.220", "t1205h2_c030_015e35fdd027"),
    (
        "tls-handshake.pcapng",
        "192.168.1.168",
        "50167",
        "40.126.24.84",
        "t120400_c030_4e8089b08790",
    ),
    (
        "browsers-x509.pcapng",
        "172.27.7.31",
        "54524",
        "13.107.21.239",
        "t1206h2_c030_044dc9b3196d",
    ),
    ("latest.pcapng", "172.16.225.48", "52940", "52.249.29.248", "t120300_c030_09f674154ab3"),
    ("latest.pcapng", "172.16.225.48", "52941", "52.249.29.248", "t120300_c030_09f674154ab3"),
)

# The two latency method names, beside the field names the Rust snapshot writes. #638
# added them on 2026-08-15, after a read found 70 committed JA4L values that no case
# compared. The omission was an oversight and no ruling made it. No comment, no issue and
# no specification section recorded a reason to leave the two fields unread.
#
# The FoxIO Python expected-output file holds a JA4L value on 68 of the 70. The precedence
# rule of `.claude/rules/external-apis.md` gives those 68 to
# `tests/test_spec_validation.py`. `omitted_cases` therefore returns the two of
# `https-connect.pcap` alone, and `TestTheJa4lValuesTheRustSnapshotHolds` below measures
# that split.
SNAPSHOT_LATENCY_METHODS = (("JA4L-C", "ja4l_c"), ("JA4L-S", "ja4l_s"))

# The method name the reference uses, beside the field name the Rust snapshot writes.
# The FoxIO Python expected-output file holds no JA4T value for any capture, so the Rust
# snapshot is the only FoxIO reference this repository holds for the method. #216 added
# `JA4T`, and #242 added the seventh snapshot. The seven local snapshots carry 39 values.
SNAPSHOT_METHODS = (("JA4", "ja4"), ("JA4S", "ja4s"), ("JA4T", "ja4t"), *SNAPSHOT_LATENCY_METHODS)

# The method the register-keyed cases below compare, and the field name it reads. No
# local snapshot holds a `ja4ts` field, so JA4TS reaches no reference value here.
SNAPSHOT_TCP_METHOD = "JA4T"

# The method the certificate cases below compare, and the field name the snapshot writes
# for it. One stream holds a list of these values rather than one value, because a
# Certificate message carries several certificates. #229 added the reading.
SNAPSHOT_CERT_METHOD = "JA4X"
SNAPSHOT_CERT_FIELD = "ja4x"

# The raw form of the certificate method. No snapshot field holds it, because
# `rust/ja4x/src/lib.rs` writes `ja4x_r` only when the caller asks for it. #267 decided
# that this project publishes the value, and the class at the end of this module compares
# it against the snapshot through the hash.
SNAPSHOT_CERT_RAW_METHOD = "JA4X_r"

# The value `hash12` of the FoxIO Rust implementation writes for a part whose list is
# empty. This module models the Rust snapshot, so it keeps that value. R8 of
# `docs/specs/foxio/JA4X.md` ruled on 2026-08-14 that `ja4plus` hashes such a part
# instead, and no local snapshot holds an empty part, so the two forms meet no case here.
ZERO_SENTINEL = "000000000000"

# The two lines that open the nested block the JA4X values sit in. `tls_certs:` opens the
# block at the two-space level, and `- x509:` opens its one list at the same level. Every
# other two-space line closes the block, because it names a field of the stream itself.
CERTIFICATE_BLOCK_OPENERS = ("tls_certs", "- x509")

# The method the JA4H cases below compare, and the field name the snapshot writes for it.
# The value sits in the `http` block, which `http:` opens at the two-space level. Its one
# list writes `- ja4h: <value>` at that same level, so the reader tells the value from a
# field of the stream by the block it stands in. #670 added the reading.
SNAPSHOT_HTTP_METHOD = "JA4H"
SNAPSHOT_HTTP_FIELD = "ja4h"
HTTP_BLOCK_OPENER = "http"

# The method the JA4SSH cases below compare. The values sit in the `ja4ssh` block, which
# `ja4ssh:` opens at the two-space level. That block writes each value as a bare list item
# at the same level. It names no field, so the reader takes a value from the block the
# line stands in. #671 added the reading.
SNAPSHOT_SSH_METHOD = "JA4SSH"
SSH_BLOCK_OPENER = "ja4ssh"

# The address fields the Rust snapshot writes for each stream.
SNAPSHOT_ADDRESS_FIELDS = ("src", "dst", "src_port", "dst_port")


class RustStream(NamedTuple):
    """One stream of a FoxIO Rust snapshot.

    Attributes:
        identity: The direction-free stream identity.
        index: The stream index the snapshot gives, as a string.
        src_port: The source port the snapshot gives.
        values: A map of method name to value.
        certs: The JA4X values of the stream, in the order the snapshot writes them.
        http: The JA4H values of the stream, in the order the snapshot writes them.
        ssh: The JA4SSH values of the stream, in the order the snapshot writes them.
    """

    identity: tuple
    index: str
    src_port: str
    values: dict
    certs: list
    http: list
    ssh: list


def read_rust_snapshot(path):
    """Return the streams one FoxIO Rust snapshot holds, keyed by stream identity.

    The snapshot is a YAML list. Each stream opens with `- stream:` at column 0, and the
    fields of that stream follow at two spaces. A nested block indents further. The
    reader takes the two-space level, and it enters three nested blocks. `tls_certs` holds
    the JA4X values, `http` holds the JA4H values, and `ja4ssh` holds the JA4SSH values.
    The reader ignores `ssh_extras`.

    Args:
        path: The path of the snapshot file.

    Returns:
        A map of stream identity to a RustStream. The index and the source port of the
        first block win, because the register key names the stream a reader sees first.
        A stream that `SNAPSHOT_ADDRESS_ALIASES` names reaches the identity ja4plus
        produces for it.

    Raises:
        AssertionError: The snapshot holds no value this module compares. An empty
            result compares equal to an empty produced list, and the caller then reports
            a pass on nothing.
    """
    streams = {}
    block = None
    in_certificates = False
    in_http = False
    in_ssh = False

    def close(block):
        if block is None:
            return
        if not all(block.get(field) for field in SNAPSHOT_ADDRESS_FIELDS):
            return
        identity = stream_identity(block["src"], block["src_port"], block["dst"], block["dst_port"])
        # A tunneled capture carries several address layers, and the snapshot reads a
        # layer ja4plus does not report. The alias names the pair ja4plus produces.
        identity = SNAPSHOT_ADDRESS_ALIASES.get(identity, identity)
        held = streams.get(identity)
        if held is None:
            streams[identity] = RustStream(
                identity=identity,
                index=block["index"],
                src_port=block["src_port"],
                values=dict(block["values"]),
                certs=list(block["certs"]),
                http=list(block["http"]),
                ssh=list(block["ssh"]),
            )
            return
        held.values.update(block["values"])
        held.certs.extend(block["certs"])
        held.http.extend(block["http"])
        held.ssh.extend(block["ssh"])

    for line in path.read_text().splitlines():
        if line.startswith("- stream:"):
            close(block)
            block = {
                "index": line.partition(": ")[2].strip(),
                "values": {},
                "certs": [],
                "http": [],
                "ssh": [],
            }
            in_certificates = False
            in_http = False
            in_ssh = False
            continue
        if block is None:
            continue
        # A field of the stream itself sits at two spaces. A deeper indent belongs to a
        # nested block, and `tls_certs` is the one nested block that holds a value this
        # module compares.
        if not line.startswith("  ") or line.startswith("   "):
            entry = line.strip()
            prefix = "- {}: ".format(SNAPSHOT_CERT_FIELD)
            if in_certificates and entry.startswith(prefix):
                block["certs"].append(entry[len(prefix) :].strip())
            continue
        stripped = line.strip()
        name, separator, value = stripped.partition(": ")
        if not separator:
            # A value of the `ja4ssh` block carries no field name, so the block decides
            # this reading. The comment above `SSH_BLOCK_OPENER` states the shape.
            if in_ssh and stripped.startswith("- "):
                block["ssh"].append(stripped[2:].strip())
                continue
            # A two-space line that carries no value opens one nested block and closes
            # every other one. `ssh_extras:` opens no block this reader enters, so it
            # closes all three.
            opener = stripped.rstrip(":")
            in_certificates = opener in CERTIFICATE_BLOCK_OPENERS
            in_http = opener == HTTP_BLOCK_OPENER
            in_ssh = opener == SSH_BLOCK_OPENER
            continue
        # The `http` block writes its one list at the two-space level, so the block the
        # line stands in tells a JA4H value from a field of the stream.
        if in_http and name == "- {}".format(SNAPSHOT_HTTP_FIELD):
            block["http"].append(value.strip())
            continue
        in_certificates = False
        in_http = False
        in_ssh = False
        if name in SNAPSHOT_ADDRESS_FIELDS:
            block[name] = value.strip()
        for method, field in SNAPSHOT_METHODS:
            if name == field:
                block["values"][method] = value.strip()
    close(block)

    # `gre-erspan-vxlan.pcap` holds a JA4T value and no handshake value, so a check for
    # the `JA4` name alone rejects it. Every method this module compares counts here.
    held = [
        stream
        for stream in streams.values()
        if stream.values or stream.certs or stream.http or stream.ssh
    ]
    assert held, "{} holds no value this module compares".format(path)
    return streams


def read_python_methods(path):
    """Return the set of method names the FoxIO Python file holds, keyed by stream.

    Args:
        path: The path of the expected-output file.

    Returns:
        A map of stream identity to a set of method names.
    """
    streams = {}
    for record in json.loads(path.read_text()):
        identity = stream_identity(
            record["src"], record["srcport"], record["dst"], record["dstport"]
        )
        names = streams.setdefault(identity, set())
        for key in record:
            if key.startswith("JA4"):
                names.add(key.partition(".")[0])
    return streams


class OmittedCase(NamedTuple):
    """One comparison the FoxIO Python file omits and the FoxIO Rust snapshot holds.

    Attributes:
        identity: The direction-free stream identity.
        index: The stream index the snapshot gives.
        src_port: The source port the snapshot gives.
        method: The method name, such as `JA4T`.
        value: The value the snapshot holds.
    """

    identity: tuple
    index: str
    src_port: str
    method: str
    value: str


def omitted_cases(capture):
    """Return every case the FoxIO Python file omits and the FoxIO Rust snapshot holds.

    Args:
        capture: The capture file name.

    Returns:
        A list of OmittedCase entries.
    """
    rust = read_rust_snapshot(RUST_DIR / RUST_SNAPSHOT_NAME.format(capture=capture))
    python = read_python_methods(VECTORS_DIR / "{}.json".format(capture))
    cases = []
    for identity, stream in rust.items():
        for method, value in stream.values.items():
            if method in python.get(identity, set()):
                continue
            cases.append(
                OmittedCase(
                    identity=identity,
                    index=stream.index,
                    src_port=stream.src_port,
                    method=method,
                    value=value,
                )
            )
    return cases


def without_the_third_part(method, value):
    """Return a JA4L value as the FoxIO Rust snapshot writes it.

    The Rust snapshot is a record of the FoxIO pin `16b96d95`, and it writes two parts.
    #825 gave a TCP value of ja4plus a third part, which the dissector at the pin
    `aaf2113` writes. A TCP value therefore equals the snapshot value in its first two
    parts. A QUIC value keeps its marker, and every other method keeps its value.

    Args:
        method: The method name, such as `JA4L-C`.
        value: The value ja4plus produced.

    Returns:
        The value without the application latency of a TCP JA4L value.
    """
    parts = value.split("_")
    if method.startswith("JA4L") and len(parts) == 3 and parts[2] != "quic":
        return "_".join(parts[:2])
    return value


def handshake_cases(capture):
    """Return every omitted case of a handshake method, for one capture.

    Issue #138 owns the handshake methods, and its rule rests on the three gaps of the
    FoxIO Python implementation. JA4T is not such a gap: the FoxIO Python implementation
    holds no JA4T value for any capture, and the register-keyed cases below own it.

    Args:
        capture: The capture file name.

    Returns:
        A list of OmittedCase entries whose method is not JA4T.
    """
    return [case for case in omitted_cases(capture) if case.method != SNAPSHOT_TCP_METHOD]


def tcp_cases(capture):
    """Return every JA4T value the FoxIO Rust snapshot of one capture holds.

    Args:
        capture: The capture file name.

    Returns:
        A list of OmittedCase entries whose method is JA4T, sorted by source port.
    """
    cases = [case for case in omitted_cases(capture) if case.method == SNAPSHOT_TCP_METHOD]
    return sorted(cases, key=lambda case: (case.index, case.src_port))


def tcp_captures():
    """Return every capture whose local Rust snapshot holds a JA4T value."""
    return tuple(capture for capture in SNAPSHOT_CAPTURES if tcp_cases(capture))


class LatencyCase(NamedTuple):
    """One JA4L value that the FoxIO Rust snapshot of one stream holds.

    Attributes:
        identity: The direction-free stream identity.
        index: The stream index the snapshot gives.
        src_port: The source port the snapshot gives.
        method: The method name, `JA4L-C` or `JA4L-S`.
        value: The value the snapshot holds.
        python_holds: True when the FoxIO Python file holds the same method on the stream.
    """

    identity: tuple
    index: str
    src_port: str
    method: str
    value: str
    python_holds: bool


def latency_cases(capture):
    """Return every JA4L value the FoxIO Rust snapshot of one capture holds.

    `omitted_cases` drops a value the FoxIO Python file also holds, and that file holds 68
    of the 70 JA4L values the local snapshots carry. This reader keeps every one, so the
    census below counts what the repository commits rather than what one rule reaches.

    Args:
        capture: The capture file name.

    Returns:
        A list of LatencyCase entries, sorted by stream index, source port and method.
    """
    names = {name for name, _ in SNAPSHOT_LATENCY_METHODS}
    rust = read_rust_snapshot(RUST_DIR / RUST_SNAPSHOT_NAME.format(capture=capture))
    python = read_python_methods(VECTORS_DIR / "{}.json".format(capture))
    cases = [
        LatencyCase(
            identity=identity,
            index=stream.index,
            src_port=stream.src_port,
            method=method,
            value=value,
            python_holds=method in python.get(identity, set()),
        )
        for identity, stream in rust.items()
        for method, value in stream.values.items()
        if method in names
    ]
    return sorted(cases, key=lambda case: (case.index, case.src_port, case.method))


def latency_captures():
    """Return every capture whose local Rust snapshot holds a JA4L value."""
    return tuple(capture for capture in SNAPSHOT_CAPTURES if latency_cases(capture))


def _tcp_value_params():
    """Return one parameter set for every JA4T value a local Rust snapshot holds.

    Each parameter set carries the register key of the case, so a mismatch that another
    issue owns reports as `xfailed` rather than as a failure.
    """
    params = []
    for capture in tcp_captures():
        for case in tcp_cases(capture):
            key = value_key(capture, case.index, case.src_port, case.method, 1)
            params.append(
                pytest.param(
                    capture,
                    case,
                    id="{}-stream{}:{}-{}.1".format(
                        capture, case.index, case.src_port, case.method
                    ),
                    marks=_deviation_marks(key),
                )
            )
    return params


def _tcp_occurrence_params():
    """Return one parameter set for every capture whose Rust snapshot holds a JA4T value."""
    return [
        pytest.param(
            capture,
            id="{}-{}".format(capture, SNAPSHOT_TCP_METHOD),
            marks=_deviation_marks(occurrence_key(capture, SNAPSHOT_TCP_METHOD)),
        )
        for capture in tcp_captures()
    ]


class CertificateCase(NamedTuple):
    """One JA4X value that the FoxIO Rust snapshot of one stream holds.

    Attributes:
        identity: The direction-free stream identity.
        index: The stream index the snapshot gives.
        src_port: The source port the snapshot gives.
        occurrence: The position of the value in the certificate list, counted from 1.
        value: The value the snapshot holds.
        python_holds: True when the FoxIO Python file holds a JA4X value for the stream.
    """

    identity: tuple
    index: str
    src_port: str
    occurrence: int
    value: str
    python_holds: bool


def certificate_cases(capture):
    """Return every JA4X value the FoxIO Rust snapshot of one capture holds.

    The reader keeps the order of the snapshot, because R10 of
    `docs/specs/foxio/JA4X.md` states that nothing sorts a certificate list.

    Args:
        capture: The capture file name.

    Returns:
        A list of CertificateCase entries, sorted by stream index and source port.
    """
    rust = read_rust_snapshot(RUST_DIR / RUST_SNAPSHOT_NAME.format(capture=capture))
    python = read_python_methods(VECTORS_DIR / "{}.json".format(capture))
    cases = []
    for identity, stream in rust.items():
        for position, value in enumerate(stream.certs, start=1):
            cases.append(
                CertificateCase(
                    identity=identity,
                    index=stream.index,
                    src_port=stream.src_port,
                    occurrence=position,
                    value=value,
                    python_holds=SNAPSHOT_CERT_METHOD in python.get(identity, set()),
                )
            )
    return sorted(cases, key=lambda case: (case.index, case.src_port, case.occurrence))


def certificate_captures():
    """Return every capture whose local Rust snapshot holds a JA4X value."""
    return tuple(capture for capture in SNAPSHOT_CAPTURES if certificate_cases(capture))


def certificate_key(capture, case):
    """Return the register key of one JA4X case, or None.

    `tests/test_spec_validation.py` builds the same key form from the FoxIO Python file,
    and that file holds a JA4X value for 18 of the 19 streams the snapshots name. One
    entry that matches two cases marks both, so this module keys the one stream that file
    omits and it leaves the other keys to that module.

    Args:
        capture: The capture file name.
        case: One CertificateCase entry.

    Returns:
        The register key, or None when `tests/test_spec_validation.py` owns the key.
    """
    if case.python_holds:
        return None
    return value_key(capture, case.index, case.src_port, SNAPSHOT_CERT_METHOD, case.occurrence)


def _certificate_value_params():
    """Return one parameter set for every JA4X value a local Rust snapshot holds.

    A case that carries a register key reports as `xfailed` while another issue owns the
    mismatch. A case whose key `tests/test_spec_validation.py` owns carries no mark, and
    a mismatch there fails both modules.
    """
    params = []
    for capture in certificate_captures():
        for case in certificate_cases(capture):
            key = certificate_key(capture, case)
            params.append(
                pytest.param(
                    capture,
                    case,
                    id="{}-stream{}:{}-{}.{}".format(
                        capture,
                        case.index,
                        case.src_port,
                        SNAPSHOT_CERT_METHOD,
                        case.occurrence,
                    ),
                    marks=_deviation_marks(key) if key else (),
                )
            )
    return params


def _certificate_raw_params():
    """Return one parameter set for every raw form a local Rust snapshot implies.

    The list carries no register mark. The register holds no key of the raw form, and a
    mark that the hashed case earns says nothing about the preimage.
    """
    return [
        pytest.param(
            capture,
            case,
            id="{}-stream{}:{}-{}.{}".format(
                capture,
                case.index,
                case.src_port,
                SNAPSHOT_CERT_RAW_METHOD,
                case.occurrence,
            ),
        )
        for capture in certificate_captures()
        for case in certificate_cases(capture)
    ]


class HttpCase(NamedTuple):
    """One JA4H value that the FoxIO Rust snapshot of one stream holds.

    Attributes:
        identity: The direction-free stream identity.
        index: The stream index the snapshot gives.
        src_port: The source port the snapshot gives.
        occurrence: The position of the value in the `http` block, counted from 1.
        value: The value the snapshot holds.
    """

    identity: tuple
    index: str
    src_port: str
    occurrence: int
    value: str


def http_cases(capture):
    """Return every JA4H value the FoxIO Rust snapshot of one capture holds.

    Args:
        capture: The capture file name.

    Returns:
        A list of HttpCase entries, sorted by stream index and source port.
    """
    rust = read_rust_snapshot(RUST_DIR / RUST_SNAPSHOT_NAME.format(capture=capture))
    cases = []
    for identity, stream in rust.items():
        for position, value in enumerate(stream.http, start=1):
            cases.append(
                HttpCase(
                    identity=identity,
                    index=stream.index,
                    src_port=stream.src_port,
                    occurrence=position,
                    value=value,
                )
            )
    return sorted(cases, key=lambda case: (case.index, case.src_port, case.occurrence))


def http_captures():
    """Return every capture whose local Rust snapshot holds a JA4H value."""
    return tuple(capture for capture in SNAPSHOT_CAPTURES if http_cases(capture))


def http_capability_decline(capture, case):
    """Return the capability decline that covers one JA4H case, or None.

    A capability decline records a capability this project chose not to build, so no
    implementation change closes the difference and no reference value decides the
    stream. `tests/foxio_deviations.py` states the two kinds, and a reader takes the kind
    from the field rather than from the prose of the cause.

    Args:
        capture: The capture file name.
        case: One HttpCase entry.

    Returns:
        The Deviation, or None when the register declines no capability on the case.
    """
    key = value_key(capture, case.index, case.src_port, SNAPSHOT_HTTP_METHOD, case.occurrence)
    deviation = lookup(DEVIATIONS, key)
    if deviation is None or not deviation.capability:
        return None
    return deviation


def comparable_http_cases(capture):
    """Return every JA4H value of one capture that a comparison here reads.

    Args:
        capture: The capture file name.

    Returns:
        A list of HttpCase entries that carry no capability decline.
    """
    return [case for case in http_cases(capture) if not http_capability_decline(capture, case)]


def _http_value_params():
    """Return one parameter set for every JA4H value this module compares.

    The list carries no register mark. `tests/test_spec_validation.py` holds the key of
    every JA4H value the FoxIO Python file publishes, and that file publishes one for
    each of these streams, so a mark here would xfail two cases against one entry.
    """
    return [
        pytest.param(
            capture,
            case,
            id="{}-stream{}:{}-{}.{}".format(
                capture,
                case.index,
                case.src_port,
                SNAPSHOT_HTTP_METHOD,
                case.occurrence,
            ),
        )
        for capture in http_captures()
        for case in comparable_http_cases(capture)
    ]


class SshCase(NamedTuple):
    """One JA4SSH value that the FoxIO Rust snapshot of one stream holds.

    Attributes:
        identity: The direction-free stream identity.
        index: The stream index the snapshot gives.
        src_port: The source port the snapshot gives.
        occurrence: The position of the value in the `ja4ssh` block, counted from 1.
        value: The value the snapshot holds.
    """

    identity: tuple
    index: str
    src_port: str
    occurrence: int
    value: str


def ssh_cases(capture):
    """Return every JA4SSH value the FoxIO Rust snapshot of one capture holds.

    JA4SSH emits one value for each window of a connection, so one entry of the `ja4ssh`
    block is one window. The occurrence is the position of that window, and the register
    keys a value by that same position.

    Args:
        capture: The capture file name.

    Returns:
        A list of SshCase entries, sorted by stream index and source port.
    """
    rust = read_rust_snapshot(RUST_DIR / RUST_SNAPSHOT_NAME.format(capture=capture))
    cases = []
    for identity, stream in rust.items():
        for position, value in enumerate(stream.ssh, start=1):
            cases.append(
                SshCase(
                    identity=identity,
                    index=stream.index,
                    src_port=stream.src_port,
                    occurrence=position,
                    value=value,
                )
            )
    return sorted(cases, key=lambda case: (case.index, case.src_port, case.occurrence))


def ssh_captures():
    """Return every capture whose local Rust snapshot holds a JA4SSH value."""
    return tuple(capture for capture in SNAPSHOT_CAPTURES if ssh_cases(capture))


def _ssh_value_params():
    """Return one parameter set for every JA4SSH value this module compares.

    The list carries no register mark, and each of the two values earns that for its own
    reason.

    `tests/test_spec_validation.py` holds the key of the first value. It compares that
    value against the FoxIO Python file, so a mark here would xfail two cases against one
    entry.

    The register declines the FoxIO Python value of the second one under #97. The
    precedence exception of `.claude/rules/external-apis.md` gives that value to the FoxIO
    Rust snapshot, so a mark here would xfail a case that passes.
    """
    return [
        pytest.param(
            capture,
            case,
            id="{}-stream{}:{}-{}.{}".format(
                capture,
                case.index,
                case.src_port,
                SNAPSHOT_SSH_METHOD,
                case.occurrence,
            ),
        )
        for capture in ssh_captures()
        for case in ssh_cases(capture)
    ]


def hash12(part):
    """Return the hash that one unhashed list produces in the FoxIO Rust snapshot.

    Args:
        part: One comma-separated list of hex object identifiers.

    Returns:
        The first 12 characters of the SHA-256 of the list. `hash12` of the FoxIO Rust
        implementation returns the zero sentinel for an empty list, so this reader
        returns it too. R8 of `docs/specs/foxio/JA4X.md` gives the hash of the empty
        string to `ja4plus`, and no local snapshot reaches that difference.
    """
    if not part:
        return ZERO_SENTINEL
    return hashlib.sha256(part.encode()).hexdigest()[:12]


def hashed_form(raw):
    """Return the JA4X value that one raw form produces.

    `rust/ja4x/src/lib.rs` hashes each of the three parts for `ja4x` and joins the same
    three parts for `ja4x_r`, so this function reverses the raw form into the value the
    FoxIO Rust snapshot holds.

    Args:
        raw: One JA4X_r value.

    Returns:
        The JA4X value of the same certificate.

    Raises:
        AssertionError: The raw form does not hold three parts.
    """
    parts = raw.split("_")
    assert len(parts) == 3, "a JA4X_r value holds three parts: {}".format(raw)
    return "_".join(hash12(part) for part in parts)


# FoxIO commit `a9fcfd21` deleted `rust/`, and #814 moved the reference to the dissector.
# The snapshots stay as a record of the pin `16b96d95`. The conformance suite now builds a
# JA4T key and a JA4X key for the same streams, so a key of this module carries this
# prefix. One entry then never marks a case of each module.
RECORD_PREFIX = "rust-record:"


def register_keys():
    """Return every register key this module reads.

    `tests/test_spec_validation.py` reads this list, because it rejects a register entry
    that matches no collected case. An entry of this module matches no case of that
    module, so the check needs both lists.

    Returns:
        A list of register keys.
    """
    keys = []
    for capture in tcp_captures():
        keys.append(occurrence_key(capture, SNAPSHOT_TCP_METHOD))
        for case in tcp_cases(capture):
            keys.append(value_key(capture, case.index, case.src_port, case.method, 1))
    for capture in certificate_captures():
        for case in certificate_cases(capture):
            key = certificate_key(capture, case)
            if key:
                keys.append(key)
    return [RECORD_PREFIX + key for key in keys]


def label(identity):
    """Return a one-line description of a stream identity."""
    (first, first_port), (second, second_port) = identity
    return "{}:{} <-> {}:{}".format(first, first_port, second, second_port)


@pytest.mark.spec_validation
class TestTheRustImplementationHoldsWhatJa4plusProduces:
    """Check ja4plus against the FoxIO Rust snapshot on the streams Python omits.

    The FoxIO Python expected-output file omits these streams, so the conformance suite
    registers them as deviations. Issue #138 settles them: the omission is a gap in the
    FoxIO Python implementation, and ja4plus matches the FoxIO Rust implementation.
    """

    @pytest.mark.parametrize("capture", DIVERGENT_CAPTURES)
    def test_the_capture_holds_a_stream_the_python_file_omits(self, capture):
        """The capture earns its place in this module only when the two references differ."""
        assert handshake_cases(capture), "{} holds no omitted stream".format(capture)

    @pytest.mark.parametrize("capture", DIVERGENT_CAPTURES)
    def test_ja4plus_produces_no_value_the_rust_snapshot_contradicts(self, capture):
        """ja4plus never emits a value on a stream that the Rust snapshot reads differently.

        A produced value that differs from the Rust value would mean ja4plus reads the
        stream wrongly. A stream ja4plus reads and the Rust snapshot holds nothing for
        would mean ja4plus invents a value. Neither happens.
        """
        produced = index_produced(VECTORS_DIR / capture)
        contradictions = []
        for case in handshake_cases(capture):
            ours = produced.get(case.identity, {}).get(case.method, ())
            if len(ours) == 1 and without_the_third_part(case.method, ours[0]) == case.value:
                continue
            if not ours:
                # ja4plus emits nothing here. That is the opposite direction, and issue
                # #138 does not own it, so this check lets it pass.
                continue
            contradictions.append(
                "{} {}: rust={} ja4plus={}".format(
                    label(case.identity), case.method, case.value, list(ours)
                )
            )
        assert not contradictions, "\n".join(contradictions)

    def test_ja4plus_matches_the_rust_value_on_every_quic_stream(self):
        """Every QUIC stream the FoxIO Python file omits produces the Rust value.

        The FoxIO Python implementation reads no QUIC handshake at all, so every QUIC
        value in the register comes from this gap. A QUIC value is one whose first
        character is `q`.
        """
        mismatches = []
        matched = 0
        for capture in DIVERGENT_CAPTURES:
            produced = index_produced(VECTORS_DIR / capture)
            for case in handshake_cases(capture):
                if not case.value.startswith("q"):
                    continue
                ours = produced.get(case.identity, {}).get(case.method, ())
                if len(ours) == 1 and ours[0] == case.value:
                    matched += 1
                    continue
                mismatches.append(
                    "{} {} {}: rust={} ja4plus={}".format(
                        capture, label(case.identity), case.method, case.value, list(ours)
                    )
                )
        assert not mismatches, "\n".join(mismatches)
        assert matched, "the vectors hold no QUIC stream the FoxIO Python file omits"


@pytest.mark.spec_validation
class TestTheStreamsThatCoalesceTheServerHelloRecord:
    """Measure each JA4S stream whose ServerHello record spans several TCP segments.

    The class above lets a stream on which ja4plus emits nothing pass, so it reports a
    pass on a comparison it never makes. These streams were exactly that case. Each
    check here names one stream and one value, so a later regression names itself.
    """

    @pytest.mark.parametrize(
        "capture,client,client_port,server,rust_value",
        COALESCED_RECORD_STREAMS,
        ids=[
            "{}:{}".format(capture, client_port)
            for capture, _, client_port, _, _ in COALESCED_RECORD_STREAMS
        ],
    )
    def test_the_stream_produces_the_foxio_rust_ja4s_value(
        self, capture, client, client_port, server, rust_value
    ):
        """ja4plus produces the JA4S value the FoxIO Rust snapshot holds."""
        identity = stream_identity(client, client_port, server, "443")
        produced = index_produced(VECTORS_DIR / capture)
        assert produced.get(identity, {}).get("JA4S", ()) == (rust_value,)

    @pytest.mark.parametrize(
        "capture,client,client_port,server,rust_value",
        COALESCED_RECORD_STREAMS,
        ids=[
            "{}:{}".format(capture, client_port)
            for capture, _, client_port, _, _ in COALESCED_RECORD_STREAMS
        ],
    )
    def test_the_foxio_python_file_omits_the_stream(
        self, capture, client, client_port, server, rust_value
    ):
        """The stream earns its place here only while the FoxIO Python file omits it.

        A vector refresh that adds a JA4S value for the stream makes the Rust snapshot
        the second reference, not the first. This check fails then, and it names the
        stream that changed.
        """
        identity = stream_identity(client, client_port, server, "443")
        python = read_python_methods(VECTORS_DIR / "{}.json".format(capture))
        assert "JA4S" not in python.get(identity, set())


@pytest.mark.spec_validation
class TestTheFoxioPythonImplementationReadsNoQuic:
    """Record the gap that issue #138 settles.

    The FoxIO Python expected-output file holds no QUIC fingerprint for any capture. The
    check states the mechanism as a measurement, so a later vector refresh that changes
    it fails here and names itself.
    """

    def test_the_python_expected_output_holds_no_quic_value(self):
        quic = []
        tcp = 0
        for path in sorted(VECTORS_DIR.glob("*.json")):
            for record in json.loads(path.read_text()):
                for key, value in record.items():
                    if not key.startswith(("JA4.", "JA4S", "JA4_")) and key != "JA4":
                        continue
                    if not isinstance(value, str):
                        continue
                    if value.startswith("q"):
                        quic.append("{}: {} = {}".format(path.name, key, value))
                    elif value.startswith("t"):
                        tcp += 1
        assert not quic, "\n".join(quic)
        # Without this check, a vector set that lost every value would pass the check
        # above on nothing.
        assert tcp > 100, "the vectors hold too few TCP values to prove the gap"


@pytest.mark.spec_validation
class TestTheJa4tValuesTheRustSnapshotHolds:
    """Compare JA4T against every JA4T value the local Rust snapshots hold.

    The FoxIO Python expected-output file holds no JA4T value, so the Rust snapshot is
    the only FoxIO reference this repository holds for the method. Before #216 the
    harness read two fields of the snapshot and never read `ja4t`, so no case compared a
    JA4T value and the suite reported green on a comparison it never made.

    Each value carries the register key `<capture>/<stream>:<port>/JA4T.1`, and the
    occurrence keys of each capture carry `<capture>/JA4T`. A mismatch that #215 owns
    reports as `xfailed`, and a mismatch the register does not name fails the suite.

    #242 added `gre-erspan-vxlan.pcap`, which is the one local case that measures D1 of
    `docs/specs/foxio/JA4T.md`. `SNAPSHOT_ADDRESS_ALIASES` names its stream, because the
    two FoxIO references name it by different addresses.
    """

    def test_the_local_snapshots_hold_the_thirty_nine_values_the_reading_counts(self):
        """`docs/specs/foxio/JA4T.md` counts 39 JA4T values in the seven local snapshots.

        A snapshot that leaves the repository takes its cases away, and the suite still
        reports green. This check makes that loss as loud as a mismatch.
        """
        counts = {capture: len(tcp_cases(capture)) for capture in tcp_captures()}
        assert counts == {
            "browsers-x509.pcapng": 3,
            "chrome-cloudflare-quic-with-secrets.pcapng": 1,
            "gre-erspan-vxlan.pcap": 1,
            "https-connect.pcap": 1,
            "latest.pcapng": 6,
            "ssh2.pcapng": 19,
            "tls3.pcapng": 8,
        }
        assert sum(counts.values()) == 39

    def test_the_suite_collects_one_case_for_every_value_the_snapshots_hold(self):
        """Fail when a snapshot value carries no case.

        The parameter list is the comparison. A reader who removes `JA4T` from
        `SNAPSHOT_METHODS` empties the list, and this check names the loss.
        """
        assert len(_tcp_value_params()) == 39

    def test_no_two_cases_share_one_register_key(self):
        """One entry that matches two cases marks both, so neither fix reports itself."""
        keys = register_keys()
        duplicates = sorted({key for key in keys if keys.count(key) > 1})
        assert not duplicates, "two cases share one register key: {}".format(duplicates)

    @pytest.mark.parametrize("capture,case", _tcp_value_params())
    def test_the_produced_ja4t_equals_the_rust_snapshot_value(self, capture, case):
        """ja4plus produces the JA4T value the FoxIO Rust snapshot holds for the stream."""
        produced = index_produced(VECTORS_DIR / capture).get(case.identity, {}).get(case.method, ())
        if not produced:
            pytest.fail(
                "{} {} {}: rust={} ja4plus=<none>".format(
                    capture, label(case.identity), case.method, case.value
                )
            )
        if produced[0] != case.value:
            pytest.fail(
                "{} {} {}: rust={} ja4plus={}".format(
                    capture, label(case.identity), case.method, case.value, produced[0]
                )
            )

    @pytest.mark.parametrize("capture", _tcp_occurrence_params())
    def test_the_produced_ja4t_count_equals_the_rust_snapshot_count(self, capture):
        """ja4plus produces one JA4T value on every stream the Rust snapshot names.

        The Rust implementation reads the first SYN of a connection alone, so it holds
        one value for each stream. A stream that produces several values is the defect
        `.claude/rules/conformance.md` names, and the value comparison above cannot
        report it, because it reads the first value alone.
        """
        produced = index_produced(VECTORS_DIR / capture)
        differences = []
        for case in tcp_cases(capture):
            ours = produced.get(case.identity, {}).get(case.method, ())
            if len(ours) != 1:
                differences.append(
                    "{} {}: rust=1 value ja4plus={} value(s)".format(
                        label(case.identity), case.method, len(ours)
                    )
                )
        assert not differences, "{}: {} stream(s) differ\n{}".format(
            capture, len(differences), "\n".join(differences)
        )


@pytest.mark.spec_validation
class TestTheJa4lValuesTheRustSnapshotHolds:
    """Measure what the JA4L fields of the local Rust snapshots reach.

    Before #638 `SNAPSHOT_METHODS` named JA4, JA4S and JA4T alone. The reader read neither
    `ja4l_c` nor `ja4l_s`, so 70 committed values reached no case. A committed value that
    no case reads moves with nothing to report the move. #638 read the omission as an
    oversight, because no comment, no issue and no specification section recorded a reason
    for it.

    The FoxIO Python expected-output file holds a JA4L value on 68 of the 70 streams.
    `.claude/rules/external-apis.md` makes `python/test/testdata/` decide where both
    references hold a value. `tests/test_spec_validation.py` therefore owns those 68, and
    this module compares none of them. The remaining two belong to `https-connect.pcap`,
    which is the unknown-port gap #138 owns, and `handshake_cases` now carries them.

    One of the 68 is the value #622 rules on, and the last check names all four readings.
    """

    def test_the_local_snapshots_hold_the_seventy_values_the_reading_counts(self):
        """The 11 local snapshots carry 70 JA4L values, measured on 2026-08-15.

        A snapshot that leaves the repository takes its values away, and the suite still
        reports green. This check makes that loss as loud as a mismatch.
        """
        counts = {capture: len(latency_cases(capture)) for capture in latency_captures()}
        assert counts == {
            "browsers-x509.pcapng": 6,
            "chrome-cloudflare-quic-with-secrets.pcapng": 4,
            "gre-erspan-vxlan.pcap": 2,
            "https-connect.pcap": 2,
            "latest.pcapng": 12,
            "ssh2.pcapng": 18,
            "tls3.pcapng": 26,
        }
        assert sum(counts.values()) == 70

    def test_the_python_file_omits_the_two_values_of_the_unknown_port_gap(self):
        """The FoxIO Python file holds 68 of the 70, and it omits both values of one stream.

        The split decides which module compares which value, so a vector refresh that
        moves it fails here and names the stream that moved.
        """
        cases = [case for capture in latency_captures() for case in latency_cases(capture)]
        omitted = [
            (case.index, case.src_port, case.method) for case in cases if not case.python_holds
        ]
        assert omitted == [("0", "54723", "JA4L-C"), ("0", "54723", "JA4L-S")]
        assert sum(case.python_holds for case in cases) == 68

    def test_the_omitted_stream_reaches_the_handshake_comparison(self):
        """`handshake_cases` carries both JA4L values, so the #138 rule compares them.

        A reader who removes a JA4L method from `SNAPSHOT_METHODS` empties this list, and
        this check names the loss.
        """
        cases = [
            case for case in handshake_cases("https-connect.pcap") if case.method.startswith("JA4L")
        ]
        assert [(case.method, case.value) for case in cases] == [
            ("JA4L-C", "45_64"),
            ("JA4L-S", "13532_57"),
        ]

    def test_the_omitted_stream_produces_both_rust_snapshot_values(self):
        """ja4plus produces both JA4L values the FoxIO Rust snapshot holds for the stream.

        The class above lets a stream on which ja4plus emits nothing pass, so it reports a
        pass on a comparison it never makes. This check names both values instead.
        """
        identity = stream_identity("10.11.12.13", "54723", "10.9.8.7", "8080")
        produced = index_produced(VECTORS_DIR / "https-connect.pcap").get(identity, {})
        # The Rust snapshot writes two parts, and the dissector at the pin `aaf2113`
        # writes a third part of `66` and `31654`. The first two parts agree with Rust.
        assert produced.get("JA4L-C") == ("45_64_66",)
        assert produced.get("JA4L-S") == ("13532_57_31654",)
        for case in handshake_cases("https-connect.pcap"):
            if case.method.startswith("JA4L"):
                [ours] = produced[case.method]
                assert without_the_third_part(case.method, ours) == case.value

    def test_the_four_readings_of_the_ruled_value_hold_their_committed_forms(self):
        """The four JA4L-S readings #622 rules on each hold the value that issue records.

        #622 ruled on 2026-08-15 that this project declines to converge on JA4L timing.
        The split is two against two, so no reference breaks the tie. FoxIO Python and
        FoxIO Zeek read 10990, and Wireshark and FoxIO Rust read 9285. The Rust reading
        was committed and no case read it, which is the finding #638 holds.

        This check names the three readings that sit in a machine-readable file, beside
        the value ja4plus publishes. A vector refresh that moves any one of them changes
        whether the ruling still describes the corpus, and it fails here.
        `docs/specs/foxio/zeek.md:280` holds the fourth reading, `10990_56_q`.
        """
        capture = "chrome-cloudflare-quic-with-secrets.pcapng"
        [case] = [
            case
            for case in latency_cases(capture)
            if case.src_port == "50280" and case.method == "JA4L-S"
        ]
        assert case.value == "9285_56"
        assert case.python_holds
        [python_value] = [
            record["JA4L-S"]
            for record in json.loads((VECTORS_DIR / "{}.json".format(capture)).read_text())
            if record.get("srcport") == "50280" and "JA4L-S" in record
        ]
        assert python_value == "10990_56"
        wireshark = (VECTORS_DIR / "wireshark_expected" / "{}.json".format(capture)).read_text()
        # The dissector file of the pin `16b96d95` held `9285_0_quic`. The file of the pin
        # `aaf2113` writes the TTL part, and the latency part still reads 9285.
        assert '"9285_56_quic"' in wireshark
        # The snapshot identity finds the produced value, so the two references name one
        # stream and the four readings above describe one connection.
        produced = index_produced(VECTORS_DIR / capture).get(case.identity, {})
        assert produced.get("JA4L-S") == ("10990_56_quic",)


@pytest.mark.spec_validation
class TestTheJa4xValuesTheRustSnapshotHolds:
    """Compare JA4X against every JA4X value the local Rust snapshots hold.

    Before #229 the reader took the two-space level of a snapshot alone, and every `ja4x`
    value sits under `tls_certs:` at a deeper indent. The five local snapshots that hold
    a certificate carried 43 JA4X values that no case compared, and the register entry
    `https-connect.pcap/JA4X` named this module as the measurement of the match.

    18 of the 19 streams also reach a case of `tests/test_spec_validation.py`, which
    compares the same value against the FoxIO Python file. `certificate_key` therefore
    keys the one stream that file omits, and it leaves the other 18 keys to that module.
    """

    def test_the_local_snapshots_hold_the_forty_three_values_the_reading_counts(self):
        """`docs/specs/foxio/JA4X.md` counts 43 JA4X values in the five local snapshots.

        A snapshot that leaves the repository takes its cases away, and the suite still
        reports green. This check makes that loss as loud as a mismatch.
        """
        counts = {capture: len(certificate_cases(capture)) for capture in certificate_captures()}
        assert counts == {
            "browsers-x509.pcapng": 7,
            "https-connect.pcap": 2,
            "latest.pcapng": 8,
            "ssh2.pcapng": 12,
            "tls-handshake.pcapng": 14,
        }
        assert sum(counts.values()) == 43

    def test_the_suite_collects_one_case_for_every_value_the_snapshots_hold(self):
        """Fail when a snapshot value carries no case.

        The parameter list is the comparison. A reader who drops the `tls_certs` branch
        of `read_rust_snapshot` empties the list, and this check names the loss.
        """
        assert len(_certificate_value_params()) == 43

    def test_the_https_connect_stream_is_the_one_stream_the_python_file_omits(self):
        """This module keys one stream, and the register entry claims that stream.

        `tests/foxio_deviations.json` holds `https-connect.pcap/JA4X` because the FoxIO
        Python implementation reads no TLS on port 8080. That stream is the one stream
        whose JA4X key no case of `tests/test_spec_validation.py` carries.
        """
        keyed = [
            (capture, case.index, case.src_port, case.occurrence)
            for capture in certificate_captures()
            for case in certificate_cases(capture)
            if certificate_key(capture, case)
        ]
        assert keyed == [
            ("https-connect.pcap", "0", "54723", 1),
            ("https-connect.pcap", "0", "54723", 2),
        ]

    def test_no_register_key_of_this_module_belongs_to_the_spec_validation_suite(self):
        """One entry that matches a case of each module marks both, so neither reports itself.

        `tests/test_spec_validation.py` builds a key for every JA4X value the FoxIO
        Python file holds. This check keeps the two key sets apart.
        """
        from tests.test_spec_validation import collected_register_keys

        shared = sorted(set(register_keys()) & collected_register_keys())
        assert not shared, "two modules share {} register key(s): {}".format(len(shared), shared)

    @pytest.mark.parametrize("capture,case", _certificate_value_params())
    def test_the_produced_ja4x_equals_the_rust_snapshot_value(self, capture, case):
        """ja4plus produces the JA4X value the FoxIO Rust snapshot holds for the position."""
        produced = (
            index_produced(VECTORS_DIR / capture)
            .get(case.identity, {})
            .get(SNAPSHOT_CERT_METHOD, ())
        )
        if len(produced) < case.occurrence:
            pytest.fail(
                "{} {} {}.{}: rust={} ja4plus=<none>".format(
                    capture,
                    label(case.identity),
                    SNAPSHOT_CERT_METHOD,
                    case.occurrence,
                    case.value,
                )
            )
        ours = produced[case.occurrence - 1]
        if ours != case.value:
            pytest.fail(
                "{} {} {}.{}: rust={} ja4plus={}".format(
                    capture,
                    label(case.identity),
                    SNAPSHOT_CERT_METHOD,
                    case.occurrence,
                    case.value,
                    ours,
                )
            )

    @pytest.mark.parametrize("capture", certificate_captures())
    def test_the_produced_ja4x_count_equals_the_rust_snapshot_count(self, capture):
        """ja4plus produces one JA4X value for each certificate the snapshot names.

        The value comparison above reads one position at a time, so a value ja4plus adds
        after the last position reaches no case. This check reports that direction.
        """
        produced = index_produced(VECTORS_DIR / capture)
        expected = Counter(case.identity for case in certificate_cases(capture))
        differences = []
        for identity, count in expected.items():
            ours = produced.get(identity, {}).get(SNAPSHOT_CERT_METHOD, ())
            if len(ours) != count:
                differences.append(
                    "{} {}: rust={} value(s) ja4plus={} value(s)".format(
                        label(identity), SNAPSHOT_CERT_METHOD, count, len(ours)
                    )
                )
        assert not differences, "{}: {} stream(s) differ\n{}".format(
            capture, len(differences), "\n".join(differences)
        )

    def test_the_https_connect_stream_produces_both_rust_snapshot_values(self):
        """The stream that the register entry names produces both values, in order.

        `tests/foxio_deviations.json` states that this module measures the match, and
        this check is that measurement. It names both values, so a later change that
        moves either one reports the value it moved.
        """
        identity = stream_identity("10.11.12.13", "54723", "10.9.8.7", "8080")
        produced = index_produced(VECTORS_DIR / "https-connect.pcap")
        assert produced.get(identity, {}).get(SNAPSHOT_CERT_METHOD, ()) == (
            "7d5dbb3783b4_2bab15409345_5e17a2514980",
            "7d5dbb3783b4_7d5dbb3783b4_9c5875a5c227",
        )


@pytest.mark.spec_validation
class TestTheJa4xRawFormTheRustSnapshotImplies:
    """Compare JA4X_r against every JA4X value the local Rust snapshots hold.

    No snapshot field holds the raw form, because `rust/ja4x/src/lib.rs` writes `ja4x_r`
    only when the caller asks for it. The same function builds one list of three parts,
    hashes each part for `ja4x` and joins the same three parts for `ja4x_r`, so the raw
    form is the preimage of the snapshot value. This class runs that comparison: it
    hashes each part of the produced raw form and reads the snapshot value.

    The comparison fails when the raw form joins another character, when a list holds
    another order, or when a list holds another object identifier. The two checks at the
    end of this class measure the first two directions rather than claiming them.
    """

    def test_the_suite_collects_one_raw_case_for_every_value_the_snapshots_hold(self):
        """The parameter list is the comparison, and a lost case is as loud as a mismatch."""
        assert len(_certificate_raw_params()) == 43

    @pytest.mark.parametrize("capture,case", _certificate_raw_params())
    def test_the_produced_raw_form_hashes_to_the_rust_snapshot_value(self, capture, case):
        """The JA4X_r value ja4plus produces hashes to the FoxIO Rust snapshot value."""
        produced = index_produced(VECTORS_DIR / capture).get(case.identity, {})
        raws = produced.get(SNAPSHOT_CERT_RAW_METHOD, ())
        if len(raws) < case.occurrence:
            pytest.fail(
                "{} {} {}.{}: rust={} ja4plus=<none>".format(
                    capture,
                    label(case.identity),
                    SNAPSHOT_CERT_RAW_METHOD,
                    case.occurrence,
                    case.value,
                )
            )
        raw = raws[case.occurrence - 1]
        hashed = hashed_form(raw)
        if hashed != case.value:
            pytest.fail(
                "{} {} {}.{}: rust={} ja4plus={} from raw={}".format(
                    capture,
                    label(case.identity),
                    SNAPSHOT_CERT_RAW_METHOD,
                    case.occurrence,
                    case.value,
                    hashed,
                    raw,
                )
            )

    @pytest.mark.parametrize("capture", certificate_captures())
    def test_the_produced_raw_form_count_equals_the_rust_snapshot_count(self, capture):
        """ja4plus produces one raw form for each certificate the snapshot names."""
        produced = index_produced(VECTORS_DIR / capture)
        expected = Counter(case.identity for case in certificate_cases(capture))
        differences = []
        for identity, count in expected.items():
            ours = produced.get(identity, {}).get(SNAPSHOT_CERT_RAW_METHOD, ())
            if len(ours) != count:
                differences.append(
                    "{} {}: rust={} value(s) ja4plus={} value(s)".format(
                        label(identity), SNAPSHOT_CERT_RAW_METHOD, count, len(ours)
                    )
                )
        assert not differences, "{}: {} stream(s) differ\n{}".format(
            capture, len(differences), "\n".join(differences)
        )

    def test_the_https_connect_stream_produces_both_raw_forms(self):
        """The stream the register entry names produces both raw forms, in order.

        The check names both values, so a later change that moves either one reports the
        value it moved. `test_the_https_connect_stream_produces_both_rust_snapshot_values`
        names the hashed value of the same two certificates.
        """
        identity = stream_identity("10.11.12.13", "54723", "10.9.8.7", "8080")
        produced = index_produced(VECTORS_DIR / "https-connect.pcap")
        assert produced.get(identity, {}).get(SNAPSHOT_CERT_RAW_METHOD, ()) == (
            "550406,55040a,55040b,550403"
            "_550406,550408,550407,55040a,550403"
            "_551d23,551d0e,551d11,551d0f,551d25,551d1f,551d20,2b06010505070101,551d13",
            "550406,55040a,55040b,550403"
            "_550406,55040a,55040b,550403"
            "_551d13,551d0f,551d25,2b06010505070101,551d1f,551d20,551d0e,551d23",
        )

    def test_a_sorted_list_reaches_no_rust_snapshot_value(self):
        """A raw form that sorts a list hashes to another value, on every case.

        R10 of `docs/specs/foxio/JA4X.md` states that nothing sorts a list. This check
        measures what the comparison above would report if this project sorted one, so
        that nobody reads the comparison as a check that cannot fail.

        All 43 certificates carry at least one list that a sort moves, measured on
        2026-08-08. A certificate whose lists are already in sorted order would measure
        nothing, so the count states that none of them is.
        """
        moved = 0
        for capture in certificate_captures():
            produced = index_produced(VECTORS_DIR / capture)
            for case in certificate_cases(capture):
                raw = produced[case.identity][SNAPSHOT_CERT_RAW_METHOD][case.occurrence - 1]
                sorted_form = "_".join(",".join(sorted(part.split(","))) for part in raw.split("_"))
                assert sorted_form != raw
                assert hashed_form(sorted_form) != case.value
                moved += 1
        assert moved == 43

    def test_another_list_separator_reaches_no_rust_snapshot_value(self):
        """A raw form that joins a list with another character hashes to another value.

        R6 states that a list joins with `,`. This check measures the separator the same
        way the check above measures the order.
        """
        moved = 0
        for capture in certificate_captures():
            produced = index_produced(VECTORS_DIR / capture)
            for case in certificate_cases(capture):
                raw = produced[case.identity][SNAPSHOT_CERT_RAW_METHOD][case.occurrence - 1]
                assert hashed_form(raw.replace(",", ";")) != case.value
                moved += 1
        assert moved == 43


@pytest.mark.spec_validation
class TestTheJa4hValuesTheRustSnapshotHolds:
    """Compare JA4H against every JA4H value the local Rust snapshots hold.

    Before #670 `read_rust_snapshot` entered the `tls_certs` block alone, and every
    `ja4h` value sits in the `http` block. The five local snapshots that hold an HTTP
    request carried 6 JA4H values that no case here compared.

    The FoxIO Python expected-output file holds a JA4H value on every one of those six
    streams. `omitted_cases` therefore reaches none of them, and the #138 rule owns none
    of them. This class is a second reference on a value `tests/test_spec_validation.py`
    already compares against the FoxIO Python file, and it holds no register key of its
    own.

    Five of the six values reach the comparison. The sixth is a QUIC stream that the
    register declines under #129, and `TestTheQuicStreamTheRegisterDeclines` below holds
    the whole reading of it.
    """

    def test_the_local_snapshots_hold_the_six_values_the_reading_counts(self):
        """A sweep under #638 counts 6 JA4H values in the twelve local snapshots.

        A snapshot that leaves the repository takes its cases away, and the suite still
        reports green. This check makes that loss as loud as a mismatch.
        """
        counts = {capture: len(http_cases(capture)) for capture in http_captures()}
        assert counts == {
            "chrome-cloudflare-quic-with-secrets.pcapng": 1,
            "https-connect.pcap": 1,
            "latest.pcapng": 1,
            "ssh2.pcapng": 2,
            "tls3.pcapng": 1,
        }
        assert sum(counts.values()) == 6

    def test_the_suite_collects_one_case_for_every_value_it_compares(self):
        """Fail when a snapshot value carries no case.

        The parameter list is the comparison. A reader who drops the `http` branch of
        `read_rust_snapshot` empties the list, and this check names the loss. One value
        of the six carries a capability decline, so the list holds five.
        """
        assert len(_http_value_params()) == 5
        declined = [
            (capture, case.index, case.src_port)
            for capture in http_captures()
            for case in http_cases(capture)
            if http_capability_decline(capture, case)
        ]
        assert declined == [("chrome-cloudflare-quic-with-secrets.pcapng", "0", "57098")]

    def test_the_python_file_holds_a_ja4h_value_on_every_stream_a_snapshot_names(self):
        """The #138 rule reaches no JA4H value, because that rule reads an omission.

        `omitted_cases` returns a case only where the FoxIO Python file omits the method
        on the stream. That file publishes a JA4H value on all six streams, so this class
        compares what no omission would ever reach. A vector refresh that drops one of
        the six moves the value under the #138 rule, and this check names the stream.
        """
        missing = []
        for capture in http_captures():
            python = read_python_methods(VECTORS_DIR / "{}.json".format(capture))
            for case in http_cases(capture):
                if SNAPSHOT_HTTP_METHOD not in python.get(case.identity, set()):
                    missing.append("{} {}".format(capture, label(case.identity)))
        assert not missing, "\n".join(missing)

    @pytest.mark.parametrize("capture,case", _http_value_params())
    def test_the_produced_ja4h_equals_the_rust_snapshot_value(self, capture, case):
        """ja4plus produces the JA4H value the FoxIO Rust snapshot holds for the stream."""
        produced = (
            index_produced(VECTORS_DIR / capture)
            .get(case.identity, {})
            .get(SNAPSHOT_HTTP_METHOD, ())
        )
        if len(produced) < case.occurrence:
            pytest.fail(
                "{} {} {}.{}: rust={} ja4plus=<none>".format(
                    capture,
                    label(case.identity),
                    SNAPSHOT_HTTP_METHOD,
                    case.occurrence,
                    case.value,
                )
            )
        ours = produced[case.occurrence - 1]
        if ours != case.value:
            pytest.fail(
                "{} {} {}.{}: rust={} ja4plus={}".format(
                    capture,
                    label(case.identity),
                    SNAPSHOT_HTTP_METHOD,
                    case.occurrence,
                    case.value,
                    ours,
                )
            )

    @pytest.mark.parametrize("capture", http_captures())
    def test_the_produced_ja4h_count_equals_the_rust_snapshot_count(self, capture):
        """ja4plus produces one JA4H value for each request the snapshot names.

        The value comparison above reads one position at a time, so a value ja4plus adds
        after the last position reaches no case. This check reports that direction, and
        it reads the streams the comparison reads.
        """
        produced = index_produced(VECTORS_DIR / capture)
        expected = Counter(case.identity for case in comparable_http_cases(capture))
        differences = []
        for identity, count in expected.items():
            ours = produced.get(identity, {}).get(SNAPSHOT_HTTP_METHOD, ())
            if len(ours) != count:
                differences.append(
                    "{} {}: rust={} value(s) ja4plus={} value(s)".format(
                        label(identity), SNAPSHOT_HTTP_METHOD, count, len(ours)
                    )
                )
        assert not differences, "{}: {} stream(s) differ\n{}".format(
            capture, len(differences), "\n".join(differences)
        )

    def test_no_local_rust_snapshot_writes_a_ja4h_raw_field(self):
        """The raw form of JA4H reaches no comparison here, because no snapshot holds one.

        `ja4plus` publishes the original-order raw form as `JA4H_ro`, and
        `tests/conformance_index.py` compares it against the FoxIO Python file. The
        `http` block of a snapshot writes the hashed value alone, so this module compares
        no raw form. A snapshot refresh that adds a raw field fails this check.
        """
        holders = [
            path.name
            for path in sorted(RUST_DIR.glob("*.snap"))
            if any(line.strip().startswith("ja4h_r") for line in path.read_text().splitlines())
        ]
        assert not holders, "\n".join(holders)
        # Without this check, an empty snapshot directory would pass the check above.
        assert len(list(RUST_DIR.glob("*.snap"))) == 12


@pytest.mark.spec_validation
class TestTheQuicStreamTheRegisterDeclines:
    """Measure the one JA4H stream that this project declines and both references hold.

    `chrome-cloudflare-quic-with-secrets.pcapng` carries the TLS secrets, so the two
    FoxIO references decrypt the QUIC traffic and read the HTTP request inside it.
    `ja4plus` reads no encrypted request, which Changelog round 26 settled and #129
    records. The register therefore carries a capability decline on the value, and
    `.claude/rules/external-apis.md` states that no implementation change closes such a
    difference.

    The two FoxIO references disagreed on the value at the earlier pin, and they agree
    at the pin `16b96d95`. `.claude/rules/external-apis.md` gives the stream to
    `python/test/testdata/` where both hold one, so the Python value stays the reference
    value here. This class records all three readings as measurements, so a reader takes
    none of them from prose.
    """

    QUIC_CAPTURE = "chrome-cloudflare-quic-with-secrets.pcapng"

    def test_the_two_foxio_references_hold_one_ja4h_value(self):
        """The agreement is a measurement, and a vector refresh that ends it fails here.

        The Rust value read 16 headers at the earlier pin, and the Python value reads 12.
        FoxIO commit `478359f3` removed the HTTP/2 pseudo-headers from the Rust value, so
        the snapshot at the pin `16b96d95` reads 12 as well. #772 moved the pin.
        """
        [case] = http_cases(self.QUIC_CAPTURE)
        assert case.value == "ge20nn12enus_60f823d07c94_000000000000_000000000000"
        records = json.loads((VECTORS_DIR / "{}.json".format(self.QUIC_CAPTURE)).read_text())
        python_values = [record["JA4H"] for record in records if "JA4H" in record]
        assert python_values == ["ge20nn12enus_60f823d07c94_000000000000_000000000000"]

    def test_ja4plus_produces_no_ja4h_value_on_the_stream(self):
        """The decline states the whole difference, and this check measures it."""
        [case] = http_cases(self.QUIC_CAPTURE)
        produced = index_produced(VECTORS_DIR / self.QUIC_CAPTURE).get(case.identity, {})
        assert produced.get(SNAPSHOT_HTTP_METHOD, ()) == ()

    def test_the_register_declines_the_value_as_a_capability(self):
        """#129 owns the decline, and the field states the kind rather than the cause.

        A capability decline bars the precedence exception of
        `.claude/rules/external-apis.md`, so no other FoxIO source holds the reference
        value for this stream.
        """
        [case] = http_cases(self.QUIC_CAPTURE)
        deviation = http_capability_decline(self.QUIC_CAPTURE, case)
        assert deviation is not None
        assert deviation.issue == 129
        assert deviation.decided
        assert deviation.capability

    def test_the_declined_value_reaches_no_comparison_of_this_module(self):
        """The one declined value stands outside the parameter list.

        A reader who removes `http_capability_decline` puts the value back, and the
        comparison then fails on a difference this project decided.
        """
        assert comparable_http_cases(self.QUIC_CAPTURE) == []


@pytest.mark.spec_validation
class TestTheJa4sshValuesTheRustSnapshotHolds:
    """Compare JA4SSH against every JA4SSH value the local Rust snapshots hold.

    Before #671 `read_rust_snapshot` read no `ja4ssh` block, and one of the twelve local
    snapshots holds such a block. `ja4__insta@ssh2.pcapng.snap:215-217` carries 2 JA4SSH
    values on stream 14, and no case here compared either one.

    The two values rest on different references, and this class holds both readings.

    1. The FoxIO Python file publishes `c36s36_c76s124_c74s5` for the first window, and
       the snapshot holds that same value. `tests/test_spec_validation.py` already
       compares it, so this class is a second reference on it.
    2. The FoxIO Python file publishes `c36s36_c0s0_c2s0` for the second window, and the
       register declines that value under #97. The precedence exception of
       `.claude/rules/external-apis.md` therefore gives the value to the FoxIO Rust
       snapshot and the Zeek baseline, which agree on `c36s52_c42s76_c51s2`.

    `docs/specs/foxio/JA4SSH.md` states reading 2 and #214 made `ja4plus` emit the window
    a connection holds open when the capture ends. **That reading rested on a comparison
    no case ran**, and this class is that comparison.
    """

    SSH_CAPTURE = "ssh2.pcapng"

    # The one stream a local Rust snapshot names a JA4SSH value for. #97 declines the
    # FoxIO Python value of its second window, and the register keys that decline here.
    SSH_IDENTITY = stream_identity("172.16.225.48", "57377", "54.160.114.75", "22")

    def test_the_local_snapshots_hold_the_two_values_the_reading_counts(self):
        """A sweep under #638 counts 2 JA4SSH values in the twelve local snapshots.

        A snapshot that leaves the repository takes its cases away, and the suite still
        reports green. This check makes that loss as loud as a mismatch.
        """
        counts = {capture: len(ssh_cases(capture)) for capture in ssh_captures()}
        assert counts == {"ssh2.pcapng": 2}
        assert sum(counts.values()) == 2
        # Without this count, an empty snapshot directory would pass the check above on
        # nothing, because `ssh_captures` would then return no capture at all.
        assert len(list(RUST_DIR.glob("*.snap"))) == 12

    def test_the_suite_collects_one_case_for_every_value_it_compares(self):
        """Fail when a snapshot value carries no case.

        The parameter list is the comparison. A reader who drops the `ja4ssh` branch of
        `read_rust_snapshot` empties the list, and this check names the loss.
        """
        assert len(_ssh_value_params()) == 2

    def test_the_register_declines_no_capability_on_either_value(self):
        """Both values reach the comparison, because neither decline is a capability one.

        A capability decline records a capability this project chose not to build, and
        `.claude/rules/external-apis.md` bars such a row from the precedence exception.
        The one entry the register holds for this stream reads `"capability": false`, so
        the exception reaches it and the comparison reads both windows.
        """
        capability = []
        for capture in ssh_captures():
            for case in ssh_cases(capture):
                key = value_key(
                    capture, case.index, case.src_port, SNAPSHOT_SSH_METHOD, case.occurrence
                )
                deviation = lookup(DEVIATIONS, key)
                if deviation is not None and deviation.capability:
                    capability.append(key)
        assert not capability, "\n".join(capability)

    def test_the_two_foxio_references_agree_on_the_first_window(self):
        """The first value needs no exception, because both references hold it.

        A vector refresh that parts the two references on this window moves the value
        under the precedence rule, and this check names it.
        """
        first, _ = ssh_cases(self.SSH_CAPTURE)
        assert first.value == "c36s36_c76s124_c74s5"
        assert self._python_values()[0] == first.value

    def test_the_two_foxio_references_part_on_the_second_window(self):
        """The disagreement is the measurement the precedence exception rests on.

        `docs/specs/foxio/JA4SSH.md` states that the FoxIO Python value is the #97 defect
        rather than a trailing window. A vector refresh that ends the disagreement fails
        here, and it names both values.
        """
        _, second = ssh_cases(self.SSH_CAPTURE)
        assert second.value == "c36s52_c42s76_c51s2"
        assert self._python_values()[1] == "c36s36_c0s0_c2s0"

    def test_the_dissector_holds_the_first_window_alone_and_214_owns_the_second(self):
        """The dissector writes no trailing window, so #214 owns the second Rust value.

        #97 declined the FoxIO Python value of the second window. #814 moved the reference
        to the dissector, and the dissector holds the first window of the stream alone.
        The second Rust value is the window ja4plus emits at the end of the capture, which
        #214 decided. The #97 key therefore leaves the register, and the occurrence key of
        the capture names #214.
        """
        from tests.foxio_deviations import occurrence_key
        from tests.wireshark_reference import index_dissector

        assert value_key(self.SSH_CAPTURE, "14", "57377", SNAPSHOT_SSH_METHOD, 2) not in DEVIATIONS
        first, _ = ssh_cases(self.SSH_CAPTURE)
        stream = index_dissector(self.SSH_CAPTURE)[first.identity]
        assert stream.methods[SNAPSHOT_SSH_METHOD] == {1: first.value}
        deviation = DEVIATIONS[occurrence_key(self.SSH_CAPTURE, SNAPSHOT_SSH_METHOD)]
        assert deviation.issue == 214
        assert deviation.decided

    def test_this_module_keys_no_ja4ssh_case_against_the_register(self):
        """A mark on either case reports a state that neither case holds.

        `tests/test_spec_validation.py` carries the key of the second window and it
        xfails there against the FoxIO Python value. The same key here marks a case that
        passes, and `strict=True` then fails the suite on a match.

        The check reads the parameter list of this module and the key list of this module,
        because a mark reaches a case through either one.
        """
        marked = [param.id for param in _ssh_value_params() if param.marks]
        assert not marked, "\n".join(marked)
        keys = register_keys()
        assert not [key for key in keys if SNAPSHOT_SSH_METHOD in key]

    @pytest.mark.parametrize("capture,case", _ssh_value_params())
    def test_the_produced_ja4ssh_equals_the_rust_snapshot_value(self, capture, case):
        """ja4plus produces the JA4SSH value the FoxIO Rust snapshot holds for the window."""
        produced = (
            index_produced(VECTORS_DIR / capture)
            .get(case.identity, {})
            .get(SNAPSHOT_SSH_METHOD, ())
        )
        if len(produced) < case.occurrence:
            pytest.fail(
                "{} {} {}.{}: rust={} ja4plus=<none>".format(
                    capture,
                    label(case.identity),
                    SNAPSHOT_SSH_METHOD,
                    case.occurrence,
                    case.value,
                )
            )
        ours = produced[case.occurrence - 1]
        if ours != case.value:
            pytest.fail(
                "{} {} {}.{}: rust={} ja4plus={}".format(
                    capture,
                    label(case.identity),
                    SNAPSHOT_SSH_METHOD,
                    case.occurrence,
                    case.value,
                    ours,
                )
            )

    @pytest.mark.parametrize("capture", ssh_captures())
    def test_the_produced_ja4ssh_count_equals_the_rust_snapshot_count(self, capture):
        """ja4plus produces one JA4SSH value for each window the snapshot names.

        The value comparison above reads one position at a time, so a value ja4plus adds
        after the last position reaches no case. This check reports that direction, and
        it is the measurement #214 rests on: the reference holds the trailing window and
        so does this project.
        """
        produced = index_produced(VECTORS_DIR / capture)
        expected = Counter(case.identity for case in ssh_cases(capture))
        differences = []
        for identity, count in expected.items():
            ours = produced.get(identity, {}).get(SNAPSHOT_SSH_METHOD, ())
            if len(ours) != count:
                differences.append(
                    "{} {}: rust={} value(s) ja4plus={} value(s)".format(
                        label(identity), SNAPSHOT_SSH_METHOD, count, len(ours)
                    )
                )
        assert not differences, "{}: {} stream(s) differ\n{}".format(
            capture, len(differences), "\n".join(differences)
        )

    def test_no_local_rust_snapshot_writes_a_ja4ssh_raw_field(self):
        """JA4SSH holds no raw form, so a raw field would be a change of the reference.

        `rust/ja4/src/ssh.rs` writes the counted value alone. A snapshot refresh that adds
        a raw field fails this check, and the check names the file.
        """
        holders = [
            path.name
            for path in sorted(RUST_DIR.glob("*.snap"))
            if any(line.strip().startswith("ja4ssh_r") for line in path.read_text().splitlines())
        ]
        assert not holders, "\n".join(holders)
        # Without this count, an empty snapshot directory would pass the check above.
        assert len(list(RUST_DIR.glob("*.snap"))) == 12

    def _python_values(self):
        """Return the JA4SSH values the FoxIO Python file holds for the one stream."""
        records = json.loads((VECTORS_DIR / "{}.json".format(self.SSH_CAPTURE)).read_text())
        held = []
        for record in records:
            identity = stream_identity(
                record["src"], record["srcport"], record["dst"], record["dstport"]
            )
            if identity == self.SSH_IDENTITY:
                held.append(record)
        [record] = held
        return [record[key] for key in sorted(key for key in record if key.startswith("JA4SSH."))]


@pytest.mark.spec_validation
class TestTheStreamIdentityOfTheTunneledCapture:
    """Measure the one stream whose two FoxIO references name different addresses.

    `gre-erspan-vxlan.pcap` carries ERSPAN inside GRE and VXLAN inside that, so one
    packet holds three address layers. The FoxIO Python file names the outer pair and
    the FoxIO Rust snapshot names the inner pair. ja4plus names the outer pair, which
    is the pair the FoxIO Python file names, so no case reached this snapshot before
    #242 and the snapshot stayed out of the repository.

    `SNAPSHOT_ADDRESS_ALIASES` records the one pair. Each check below measures one part
    of it, because an identity that matches too loosely turns a real difference into a
    passing comparison.
    """

    def test_the_two_foxio_references_name_the_stream_by_different_addresses(self):
        """The disagreement the alias records is a measurement, not a reading.

        A vector refresh that makes the two references agree removes the reason for the
        alias. This check fails then, and it names the addresses that moved.
        """
        snapshot = (RUST_DIR / RUST_SNAPSHOT_NAME.format(capture=TUNNELED_CAPTURE)).read_text()
        fields = dict(
            line.strip().split(": ", 1) for line in snapshot.splitlines() if ": " in line.strip()
        )
        assert (fields["src"], fields["dst"]) == ("10.16.27.12", "10.16.27.131")
        [record] = json.loads((VECTORS_DIR / "{}.json".format(TUNNELED_CAPTURE)).read_text())
        assert (record["src"], record["dst"]) == ("100.20.9.2", "100.20.9.1")
        # The two references agree on the port pair, and the ports come from the inner
        # layer. The address layer is the whole disagreement.
        assert (fields["src_port"], fields["dst_port"]) == ("65174", "80")
        assert (record["srcport"], record["dstport"]) == ("65174", "80")

    def test_the_snapshot_pair_reaches_no_value_ja4plus_produces(self):
        """Without the alias the case compares against a stream that holds nothing.

        This check states why the alias exists. A reader who deletes the alias makes
        the JA4T case report `ja4plus=<none>`, which names the address layer and not
        the value.
        """
        assert TUNNEL_INNER_IDENTITY not in index_produced(VECTORS_DIR / TUNNELED_CAPTURE)

    def test_the_alias_maps_the_snapshot_pair_to_the_pair_ja4plus_produces(self):
        """The reader returns the outer pair for the stream the snapshot names inside."""
        streams = read_rust_snapshot(RUST_DIR / RUST_SNAPSHOT_NAME.format(capture=TUNNELED_CAPTURE))
        assert list(streams) == [TUNNEL_OUTER_IDENTITY]
        assert TUNNEL_OUTER_IDENTITY in index_produced(VECTORS_DIR / TUNNELED_CAPTURE)

    @pytest.mark.parametrize(
        "src,src_port,dst,dst_port",
        (
            ("203.0.113.9", "65174", "10.16.27.131", "80"),
            ("10.16.27.12", "65174", "203.0.113.9", "80"),
            ("203.0.113.9", "65174", "203.0.113.9", "80"),
            ("10.16.27.12", "1234", "10.16.27.131", "80"),
            ("10.16.27.12", "65174", "10.16.27.131", "8080"),
            ("100.20.9.2", "65174", "100.20.9.1", "80"),
        ),
    )
    def test_a_stream_the_alias_does_not_name_finds_no_entry(self, src, src_port, dst, dst_port):
        """A wrong address or a wrong port finds no alias, so the case fails.

        A port-pair identity would match every stream on ports 65174 and 80, and
        `ssh2.pcapng` alone holds 19 JA4T streams. The map is keyed on both addresses
        and both ports, so each substitution below reaches nothing. The last one is the
        outer pair, which the map holds as a value and never as a key.
        """
        # An empty map passes every substitution below, so the check would report a pass
        # on nothing. The one key the map holds makes each substitution a comparison.
        assert TUNNEL_INNER_IDENTITY in SNAPSHOT_ADDRESS_ALIASES
        assert stream_identity(src, src_port, dst, dst_port) not in SNAPSHOT_ADDRESS_ALIASES

    def test_the_alias_moves_no_other_capture(self):
        """One alias entry that matched a second capture would rename a working stream."""
        for capture in SNAPSHOT_CAPTURES:
            if capture == TUNNELED_CAPTURE:
                continue
            path = RUST_DIR / RUST_SNAPSHOT_NAME.format(capture=capture)
            assert not set(read_rust_snapshot(path)) & set(SNAPSHOT_ADDRESS_ALIASES.values())

    def test_the_stream_measures_d1_and_the_two_forms_agree(self):
        """The comparison D1 needs names both values, so a move of either one reports.

        The user decided the two-digit form on 2026-08-08, and #215 records it as D1.
        `ja4plus` writes `8192_00_00_00`. The FoxIO Rust snapshot held `8192__0_0` at
        the earlier pin, and FoxIO commit `08617cc3` moved it to the two-digit form. The
        snapshot at the pin `16b96d95` holds the value `ja4plus` writes, and #772 moved
        the pin.
        """
        streams = read_rust_snapshot(RUST_DIR / RUST_SNAPSHOT_NAME.format(capture=TUNNELED_CAPTURE))
        # The snapshot holds two JA4L values on the same stream, and #638 added them to
        # the reader. Both agree with the FoxIO Python file, so neither reaches a case
        # here and D1 stays the one divergence of this capture.
        assert streams[TUNNEL_OUTER_IDENTITY].values == {
            SNAPSHOT_TCP_METHOD: "8192_00_00_00",
            "JA4L-C": "953_64",
            "JA4L-S": "997_64",
        }
        produced = index_produced(VECTORS_DIR / TUNNELED_CAPTURE).get(TUNNEL_OUTER_IDENTITY, {})
        assert produced.get(SNAPSHOT_TCP_METHOD) == ("8192_00_00_00",)

    def test_the_register_holds_no_entry_for_the_stream(self):
        """The two forms agree, so the value case needs no register entry.

        The entry against #215 carried `strict=True`, so the refresh to the pin
        `16b96d95` failed the suite the moment the two forms agreed. #772 removed it.
        """
        key = value_key(TUNNELED_CAPTURE, "0", "65174", SNAPSHOT_TCP_METHOD, 1)
        assert key not in DEVIATIONS
        # The count comparison passes, because ja4plus emits one value on the stream.
        assert occurrence_key(TUNNELED_CAPTURE, SNAPSHOT_TCP_METHOD) not in DEVIATIONS


@pytest.mark.spec_validation
class TestTheLocalSnapshotsHoldNoJa4tsValue:
    """Record that JA4TS reaches no FoxIO reference value in this repository.

    `docs/specs/foxio/JA4T.md` reports no `ja4ts` value in `rust/ja4/src/snapshots/`, in
    `wireshark/test/testdata/` or in `python/test/testdata/`. The Zeek baseline holds
    one, and #198 owns that reading. **JA4TS therefore stays uncovered here.** A snapshot
    refresh that adds a `ja4ts` field fails this check, and the check names the file.
    """

    def test_no_local_rust_snapshot_writes_a_ja4ts_field(self):
        holders = [
            path.name
            for path in sorted(RUST_DIR.glob("*.snap"))
            if any(line.strip().startswith("ja4ts:") for line in path.read_text().splitlines())
        ]
        assert not holders, "\n".join(holders)
        # Without this check, an empty snapshot directory would pass the check above.
        assert len(list(RUST_DIR.glob("*.snap"))) == 12

    def test_no_foxio_python_expected_output_holds_a_ja4t_or_a_ja4ts_key(self):
        """The FoxIO Python implementation writes neither method, so it decides neither."""
        keys = set()
        for path in sorted(VECTORS_DIR.glob("*.json")):
            for record in json.loads(path.read_text()):
                keys.update(record)
        assert not {key for key in keys if key.startswith(("JA4T", "JA4TS"))}
