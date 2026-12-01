#!/usr/bin/env python3
"""Refresh the committed FoxIO conformance vectors from a pinned upstream commit.

The vectors are committed to this repository, so the test suite never needs the
network. Run this script by hand to move the vectors to a newer upstream commit.

Usage:
    python tests/download_test_vectors.py
"""

import json
import urllib.request
from pathlib import Path

# The upstream commit that supplies the captures, the dissector files and the Zeek JA4
# baselines. A vector set that mixes commits cannot be reproduced, so every source that
# exists at this commit moves with it. #814 moved the pin to `aaf2113`.
FOXIO_COMMIT = "aaf2113031b76e98642355b69bf83799c3e6b9af"
FOXIO_REPO = "https://github.com/FoxIO-LLC/ja4"
FOXIO_RAW = f"https://raw.githubusercontent.com/FoxIO-LLC/ja4/{FOXIO_COMMIT}"

# The upstream commit that supplies the FoxIO Python files and the FoxIO Rust snapshots.
# FoxIO commit `a9fcfd21` deleted `python/` and `rust/` on 2026-11-17, so `FOXIO_COMMIT`
# holds neither directory. The two stay as a record of this pin.
RECORD_COMMIT = "16b96d95c220762cf658f67d678cda2aac95c81e"
RECORD_RAW = f"https://raw.githubusercontent.com/FoxIO-LLC/ja4/{RECORD_COMMIT}"

# The upstream commit that supplies the Zeek baselines. FoxIO commit `4e91886c` replaced
# the Zeek scripts with a plugin and removed `zeek/tests/Traces/`, so `FOXIO_COMMIT` holds
# none of the seven baselines. #772 kept them at the earlier pin. A move to the new
# `zeek/testing/Baseline/` directory reads a different implementation, and
# `docs/specs/foxio/zeek.md` holds the ruling on which baseline is usable as a vector.
ZEEK_COMMIT = "27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8"
ZEEK_RAW = f"https://raw.githubusercontent.com/FoxIO-LLC/ja4/{ZEEK_COMMIT}"

PCAP_DIR = "pcap"
EXPECTED_DIR = "python/test/testdata"
WIRESHARK_EXPECTED_DIR = "wireshark/test/testdata"
RUST_EXPECTED_DIR = "rust/ja4/src/snapshots"
ZEEK_EXPECTED_DIR = "zeek/tests/Traces"
ZEEK_BASELINE_DIR = "zeek/testing/Baseline"
ZEEK_TRACE_DIR = "zeek/testing/traces"

VECTORS_DIR = Path(__file__).parent / "foxio_vectors"
WIRESHARK_DIR = VECTORS_DIR / "wireshark_expected"
RUST_DIR = VECTORS_DIR / "rust_expected"
ZEEK_DIR = VECTORS_DIR / "zeek_expected"
ZEEK_JA4_DIR = VECTORS_DIR / "zeek_baseline"

# Every capture in the upstream `pcap/` directory at `RECORD_COMMIT` that has a FoxIO
# Python expected-output file. Each one is a capture of `FOXIO_COMMIT` too.
CAPTURES = [
    "CVE-2018-6794.pcap",
    "badcurveball.pcap",
    "browsers-x509.pcapng",
    "chrome-cloudflare-quic-with-secrets.pcapng",
    "dhcp.pcapng",
    "dhcpv6.pcap",
    "gre-erspan-vxlan.pcap",
    "gre-sample.pcap",
    "http-empty-useragent.pcap",
    "http1-with-cookies.pcapng",
    "http1.pcapng",
    "http2-with-cookies.pcapng",
    "https-connect.pcap",
    "https3-301-get.pcap",
    "ipv6.pcapng",
    "latest.pcapng",
    "macos_tcp_flags.pcap",
    "quic-tls-handshake.pcapng",
    "quic-with-several-tls-frames.pcapng",
    "sigalg-grease.pcapng",
    "single-packets.pcap",
    "socks-https-example.pcap",
    "socks4-https.pcap",
    "ssh-r.pcap",
    "ssh-scp-1050.pcap",
    "ssh.pcapng",
    "ssh2-malformed.pcap",
    "ssh2-moloch-crash.pcap",
    "ssh2.pcapng",
    "sshv1.pcap",
    "tcpdump-geneve.pcap",
    "tls-alpn-h2.pcap",
    "tls-handshake.pcapng",
    "tls-non-ascii-alpn.pcapng",
    "tls-sni.pcapng",
    "tls12.pcap",
    "tls3.pcapng",
    "v6.pcap",
]

# The captures of `pcap/` at `FOXIO_COMMIT` that no FoxIO Python file covers. #814 added
# them.
NEW_CAPTURES = [
    "accecn_handshake.pcap",
    "geneve.pcap",
    "http-accept-language.pcap",
]

# The capture that `wireshark/test/testdata/` holds beside the dissector files, and the
# capture that `zeek/testing/traces/` holds for the DTLS baseline. Neither one sits under
# `pcap/` by that name: `pcap/dtls-udp.notest.cap` holds the same bytes as the second.
DISSECTOR_CAPTURE = "ja4s-alpn.pcap"
ZEEK_TRACE = "dtls-udp.pcap"

# Every dissector file of `wireshark/test/testdata/` at `FOXIO_COMMIT`. The conformance
# suite reads each one through `tests/wireshark_reference.py`.
WIRESHARK_CAPTURES = [
    "CVE-2018-6794.pcap",
    "accecn_handshake.pcap",
    "badcurveball.pcap",
    "browsers-x509.pcapng",
    "chrome-cloudflare-quic-with-secrets.pcapng",
    "dhcp.pcapng",
    "dhcpv6.pcap",
    "geneve.pcap",
    "gre-erspan-vxlan.pcap",
    "gre-sample.pcap",
    "http-accept-language.pcap",
    "http-empty-useragent.pcap",
    "http1-with-cookies.pcapng",
    "http1.pcapng",
    "http2-with-cookies.pcapng",
    "https-connect.pcap",
    "https3-301-get.pcap",
    "ipv6.pcapng",
    "latest.pcapng",
    "macos_tcp_flags.pcap",
    "quic-tls-handshake.pcapng",
    "quic-with-several-tls-frames.pcapng",
    "sigalg-grease.pcapng",
    "single-packets.pcap",
    "socks-https-example.pcap",
    "socks4-https.pcap",
    "ssh-r.pcap",
    "ssh-scp-1050.pcap",
    "ssh.pcapng",
    "ssh2-malformed.pcap",
    "ssh2-moloch-crash.pcap",
    "ssh2.pcapng",
    "sshv1.pcap",
    "tcpdump-geneve.pcap",
    "tls-alpn-h2.pcap",
    "tls-handshake.pcapng",
    "tls-non-ascii-alpn.pcapng",
    "tls-sni.pcapng",
    "tls12.pcap",
    "tls3.pcapng",
    "v6.pcap",
]

# The dissector files that must hold a value. The dissector is the only FoxIO
# implementation that writes a JA4D6 value, and an empty file would compare nothing. A
# different file may hold an empty array, because the dissector writes no value for
# `tls12.pcap`, for example.
NON_EMPTY_WIRESHARK_CAPTURES = ("dhcp.pcapng", "dhcpv6.pcap")

# The three Zeek baselines that hold a JA4 value, each with the capture it reads. The
# maintainer ruled on 2026-12-01 that they decide the JA4 value, and
# `tests/zeek_ja4_reference.py` reads them.
ZEEK_JA4_BASELINES = [
    ("tests.ja4-dtls", "dtls-udp.pcap"),
    ("tests.ja4-tls", "tls-handshake.pcapng"),
    ("tests.ja4-tls-grease", "sigalg-grease.pcapng"),
]

# The FoxIO Python implementation reads no QUIC handshake, it reads no TLS on a port it
# does not know, and it reads no ServerHello whose handshake record spans several TCP
# segments. The FoxIO Rust implementation reads all three, so its snapshot holds a
# stream that the expected-output file of the same capture omits. Issue #138 settles the
# first two, issue #151 settles the third, and `tests/test_foxio_rust_parity.py` holds
# the measurement.
#
# `gre-erspan-vxlan.pcap` is here for a fourth reason. The FoxIO Python implementation
# writes no JA4T value for any capture, so its snapshot holds the one local JA4T value
# that reaches D1 of `docs/specs/foxio/JA4T.md`. #242 added it.
#
# `sigalg-grease.pcapng` is here for the same reason. Its snapshot holds the JA4T value
# of the capture, and the FoxIO Python implementation writes none. #772 added it.
RUST_CAPTURES = [
    "browsers-x509.pcapng",
    "chrome-cloudflare-quic-with-secrets.pcapng",
    "gre-erspan-vxlan.pcap",
    "https-connect.pcap",
    "latest.pcapng",
    "quic-tls-handshake.pcapng",
    "quic-with-several-tls-frames.pcapng",
    "sigalg-grease.pcapng",
    "ssh2.pcapng",
    "tls-handshake.pcapng",
    "tls-sni.pcapng",
    "tls3.pcapng",
]

# The Rust implementation writes one insta snapshot for each capture, under this name.
RUST_SNAPSHOT_NAME = "ja4__insta@{capture}.snap"

# The snapshot fields `tests/test_foxio_rust_parity.py` compares. A snapshot that writes
# none of them reaches no case. #670 added the JA4H comparison and #671 added the JA4SSH
# comparison, and #684 added the two forms below.
#
# Each form carries the text that stands ahead of the value. A form that omits the list
# marker of a nested block matches nothing. The `tls_certs` block writes `- ja4x: <value>`
# and the `http` block writes `- ja4h: <value>`. The `ja4ssh` block names no field, so its
# opener `ja4ssh:` carries the method.
RUST_COMPARED_FIELDS = (
    b"ja4: ",
    b"ja4s: ",
    b"ja4t: ",
    b"- ja4x: ",
    b"- ja4h: ",
    b"ja4ssh:",
)

# The seven btest baselines of the FoxIO Zeek package, each with the log it writes. The
# FoxIO Zeek package is the one FoxIO implementation that publishes a JA4TS value, so
# these files are the only FoxIO reference JA4TS reaches. #515 committed them.
# `zeek/tests/btest.cfg` points every test at the `pcap/` directory above, so each
# baseline reads a capture `CAPTURES` already names.
ZEEK_BASELINES = [
    ("Scripts.ja4-conn", "conn.log"),
    ("Scripts.ja4-conn-tls3", "conn.log"),
    ("Scripts.ja4-conn-quic", "conn.log"),
    ("Scripts.ja4-dhcp", "ja4d.log"),
    ("Scripts.ja4-http1-with-cookies", "http.log"),
    ("Scripts.ja4-ssh2", "ja4ssh.log"),
    ("Scripts.ja4-tls-handshake", "ssl.log"),
]

NOTICE_TEMPLATE = """\
FoxIO JA4+ conformance vectors
==============================

Almost every file in this directory is not the work of the ja4plus authors. Those
files are copied without change from the FoxIO JA4+ repository, so that the
conformance suite compares ja4plus against the reference output without network
access. The section `Captures the ja4plus authors built` names the exception.

Upstream repository: {repo}
Upstream commit:     {commit}
Record commit:       {record_commit}

The upstream commit supplies every capture, every dissector file and the Zeek JA4
baselines. FoxIO commit `a9fcfd21` deleted `python/` and `rust/` on 2026-11-17, so the
FoxIO Python files and the FoxIO Rust snapshots come from the record commit. They stay
as a record of that pin, and the conformance suite reads the Python files for the four
JA4 methods alone. `docs/specs/foxio/README.md` states the order of authority.

Source paths in that repository:

    {pcap_dir}/<capture>                  ->  tests/foxio_vectors/<capture>
    {expected_dir}/<capture>.json  ->  tests/foxio_vectors/<capture>.json   (record commit)

This directory holds {capture_count} FoxIO captures. {count} of them carry a FoxIO
Python expected-output file. These {new_count} captures of `{pcap_dir}/` carry none:

{new_captures}

`{wireshark_dir}/{dissector_capture}` supplies `{dissector_capture}`, and
`{zeek_trace_dir}/{zeek_trace}` supplies `{zeek_trace}`. `{pcap_dir}/dtls-udp.notest.cap`
holds the same bytes as the second.

The subdirectory `wireshark_expected/` holds {wireshark_count} dissector files:

    {wireshark_dir}/<capture>.json
        ->  tests/foxio_vectors/wireshark_expected/<capture>.json

for each of these captures:

{wireshark_captures}

The dissector is the reference of JA4H, JA4S, JA4X, JA4L, JA4SSH, JA4T, JA4TS and
JA4D. `tests/wireshark_reference.py` maps each frame of a file to its stream.

The subdirectory `zeek_baseline/` holds {zeek_ja4_count} Zeek baselines of the upstream
commit:

    {zeek_baseline_dir}/<test>/output
        ->  tests/foxio_vectors/zeek_baseline/<test>/output

for each of these tests, beside the capture each one reads:

{zeek_ja4_baselines}

The maintainer ruled on 2026-12-01 that these baselines decide the JA4 value.
`tests/zeek_ja4_reference.py` reads them.

The subdirectory `rust_expected/` holds {rust_count} FoxIO Rust snapshots of the record
commit:

    {rust_dir}/ja4__insta@<capture>.snap
        ->  tests/foxio_vectors/rust_expected/ja4__insta@<capture>.snap

for each of these captures:

{rust_captures}

`tests/test_foxio_rust_parity.py` compares them as a record of the deleted code. Issue
#138 and issue #151 record why each snapshot was copied.

The subdirectory `zeek_expected/` holds {zeek_count} btest baselines. They come from
the commit below, because neither commit above holds `{zeek_dir}`:

    {zeek_commit}

    {zeek_dir}/<directory>/<log>
        ->  tests/foxio_vectors/zeek_expected/<directory>/<log>

for each of these baselines:

{zeek_baselines}

`tests/test_foxio_zeek_ja4ts.py` compares the nine JA4TS values this project adopts,
and `tests/compare_zeek_baselines.py` reads all seven files with no external checkout.
`docs/specs/foxio/zeek.md` records which baseline is usable as a vector.

Captures the ja4plus authors built
----------------------------------

`alpn-condition.pcap` is not FoxIO material. The ja4plus authors built it for #141,
and `tests/build_alpn_condition_capture.py` writes it. The FoxIO vector set holds no
capture that separates the JA4 ALPN rules, so #141 built one.

`alpn-condition.pcap.json` holds a measurement, not a copy. It records what the FoxIO
Python implementation writes for the capture at the commit below, which was the pin of
this directory when #141 measured it:

    {zeek_commit}

The FoxIO Rust implementation writes the same two JA4 values.
`docs/implementation_notes.md` holds both commands and their output.

This script does not write these two files, and it does not delete them.

To move to a newer upstream commit, change FOXIO_COMMIT in
tests/download_test_vectors.py and run that script. The script rewrites this
file.

License
-------

The FoxIO repository publishes two licenses, and both apply to this directory.

JA4S, JA4H, JA4L, JA4LS, JA4X, JA4T, JA4TS, JA4TScan, JA4D, JA4D6, JA4SScan,
JA4E and JA4SSH are under the FoxIO License 1.1:

    {repo}/blob/{commit}/LICENSE

JA4 itself, which is TLS client fingerprinting, is under a BSD 3-Clause license:

    {repo}/blob/{commit}/LICENSE-JA4

Copyright (c) 2026 FoxIO. The ja4plus project is not affiliated with FoxIO, LLC
and claims no right in the FoxIO material.
"""


def _fetch(url: str) -> bytes:
    """Return the body of the URL.

    Args:
        url: The address to read.

    Returns:
        The response body.

    Raises:
        urllib.error.URLError: The download failed.
    """
    with urllib.request.urlopen(url) as response:
        return response.read()


def keeps_rust_snapshot(snapshot: bytes) -> bool:
    """Return True where the snapshot holds a value of a method the parity module compares.

    A snapshot that writes none of these fields compares no value, and the reference test
    would then report a pass on nothing. That is the defect #115 closes.
    `gre-erspan-vxlan.pcap` writes `ja4t` alone, so a check for `ja4` alone refuses it.
    `tests/test_foxio_rust_parity.py` strips each line before it matches, so this function
    strips too.

    Args:
        snapshot: The bytes of one FoxIO Rust snapshot.

    Returns:
        True where one line of the snapshot starts with an entry of
        `RUST_COMPARED_FIELDS`.
    """
    return any(line.strip().startswith(RUST_COMPARED_FIELDS) for line in snapshot.splitlines())


def notice_text() -> str:
    """Return the NOTICE file that describes the vector set this script writes."""
    return NOTICE_TEMPLATE.format(
        repo=FOXIO_REPO,
        commit=FOXIO_COMMIT,
        record_commit=RECORD_COMMIT,
        pcap_dir=PCAP_DIR,
        expected_dir=EXPECTED_DIR,
        capture_count=len(CAPTURES) + len(NEW_CAPTURES) + 2,
        count=len(CAPTURES),
        new_count=len(NEW_CAPTURES),
        new_captures="\n".join("    {}".format(name) for name in NEW_CAPTURES),
        dissector_capture=DISSECTOR_CAPTURE,
        zeek_trace_dir=ZEEK_TRACE_DIR,
        zeek_trace=ZEEK_TRACE,
        wireshark_dir=WIRESHARK_EXPECTED_DIR,
        wireshark_count=len(WIRESHARK_CAPTURES),
        wireshark_captures="\n".join("    {}".format(name) for name in WIRESHARK_CAPTURES),
        zeek_ja4_count=len(ZEEK_JA4_BASELINES),
        zeek_baseline_dir=ZEEK_BASELINE_DIR,
        zeek_ja4_baselines="\n".join(
            "    {}  ({})".format(name, capture) for name, capture in ZEEK_JA4_BASELINES
        ),
        rust_dir=RUST_EXPECTED_DIR,
        rust_count=len(RUST_CAPTURES),
        rust_captures="\n".join("    {}".format(name) for name in RUST_CAPTURES),
        zeek_dir=ZEEK_EXPECTED_DIR,
        zeek_commit=ZEEK_COMMIT,
        zeek_count=len(ZEEK_BASELINES),
        zeek_baselines="\n".join(
            "    {}/{}".format(directory, log_name) for directory, log_name in ZEEK_BASELINES
        ),
    )


def download() -> None:
    """Write every vector and the NOTICE file into tests/foxio_vectors.

    The function overwrites the files that are already present, so that the
    directory always matches FOXIO_COMMIT and RECORD_COMMIT exactly.

    Raises:
        urllib.error.URLError: A download failed.
        ValueError: An expected-output file is not a JSON array, or holds no value.
    """
    for directory in (VECTORS_DIR, WIRESHARK_DIR, RUST_DIR, ZEEK_DIR, ZEEK_JA4_DIR):
        directory.mkdir(parents=True, exist_ok=True)

    for capture in CAPTURES:
        print(f"{capture}")
        (VECTORS_DIR / capture).write_bytes(_fetch(f"{FOXIO_RAW}/{PCAP_DIR}/{capture}"))

        expected_name = f"{capture}.json"
        expected = _fetch(f"{RECORD_RAW}/{EXPECTED_DIR}/{expected_name}")
        # A truncated download still writes a file. Parsing it here fails the
        # refresh instead of leaving a broken vector for the conformance suite.
        if not isinstance(json.loads(expected), list):
            raise ValueError(f"{expected_name} is not a JSON array")
        (VECTORS_DIR / expected_name).write_bytes(expected)

    for capture in NEW_CAPTURES:
        print(f"{capture}")
        (VECTORS_DIR / capture).write_bytes(_fetch(f"{FOXIO_RAW}/{PCAP_DIR}/{capture}"))
    print(f"{DISSECTOR_CAPTURE}")
    (VECTORS_DIR / DISSECTOR_CAPTURE).write_bytes(
        _fetch(f"{FOXIO_RAW}/{WIRESHARK_EXPECTED_DIR}/{DISSECTOR_CAPTURE}")
    )
    print(f"{ZEEK_TRACE}")
    (VECTORS_DIR / ZEEK_TRACE).write_bytes(_fetch(f"{FOXIO_RAW}/{ZEEK_TRACE_DIR}/{ZEEK_TRACE}"))

    for capture in WIRESHARK_CAPTURES:
        expected_name = f"{capture}.json"
        print(f"wireshark_expected/{expected_name}")
        expected = _fetch(f"{FOXIO_RAW}/{WIRESHARK_EXPECTED_DIR}/{expected_name}")
        entries = json.loads(expected)
        if not isinstance(entries, list):
            raise ValueError(f"{expected_name} is not a JSON array")
        # An empty DHCP file compares no value, and the JA4D reference test would then
        # report a pass on nothing. That is the defect #109 closes.
        if not entries and capture in NON_EMPTY_WIRESHARK_CAPTURES:
            raise ValueError(f"wireshark_expected/{expected_name} is an empty array")
        (WIRESHARK_DIR / expected_name).write_bytes(expected)

    for name, _ in ZEEK_JA4_BASELINES:
        print(f"zeek_baseline/{name}/output")
        baseline = _fetch(f"{FOXIO_RAW}/{ZEEK_BASELINE_DIR}/{name}/output")
        # A baseline that holds the btest header alone compares no value.
        if not any(line and not line.startswith(b"#") for line in baseline.splitlines()):
            raise ValueError(f"zeek_baseline/{name}/output holds no value")
        (ZEEK_JA4_DIR / name).mkdir(parents=True, exist_ok=True)
        (ZEEK_JA4_DIR / name / "output").write_bytes(baseline)

    for capture in RUST_CAPTURES:
        snapshot_name = RUST_SNAPSHOT_NAME.format(capture=capture)
        print(f"rust_expected/{snapshot_name}")
        snapshot = _fetch(f"{RECORD_RAW}/{RUST_EXPECTED_DIR}/{snapshot_name}")
        if not keeps_rust_snapshot(snapshot):
            raise ValueError(f"rust_expected/{snapshot_name} holds no fingerprint value")
        (RUST_DIR / snapshot_name).write_bytes(snapshot)

    for directory, log_name in ZEEK_BASELINES:
        print(f"zeek_expected/{directory}/{log_name}")
        baseline = _fetch(f"{ZEEK_RAW}/{ZEEK_EXPECTED_DIR}/{directory}/{log_name}")
        # A baseline with no `#fields` line names no column, so every reader of it
        # returns nothing and the comparison reports a pass on nothing. A baseline with
        # no data row compares no value for the same reason.
        lines = [line.strip() for line in baseline.splitlines()]
        if not any(line.startswith(b"#fields") for line in lines):
            raise ValueError(f"zeek_expected/{directory}/{log_name} names no column")
        if not any(line and not line.startswith(b"#") for line in lines):
            raise ValueError(f"zeek_expected/{directory}/{log_name} holds no data row")
        (ZEEK_DIR / directory).mkdir(parents=True, exist_ok=True)
        (ZEEK_DIR / directory / log_name).write_bytes(baseline)

    (VECTORS_DIR / "NOTICE").write_text(notice_text())
    print(f"{len(CAPTURES) + len(NEW_CAPTURES) + 2} captures written to {VECTORS_DIR}")
    print(f"{len(WIRESHARK_CAPTURES)} dissector files written to {WIRESHARK_DIR}")
    print(f"{len(ZEEK_JA4_BASELINES)} Zeek JA4 baselines written to {ZEEK_JA4_DIR}")
    print(f"{len(RUST_CAPTURES)} expected-output files written to {RUST_DIR}")
    print(f"{len(ZEEK_BASELINES)} baselines written to {ZEEK_DIR}")


if __name__ == "__main__":
    download()
