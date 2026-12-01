"""
FoxIO JA4+ conformance suite.

The suite compares one method on one stream at a time. Each comparison is one test
case, and its identifier names the vector, the stream and the occurrence key, so a
failure names the vector, the stream, the method, the expected value and the produced
value on its own.

`tests/conformance_index.py` holds the index. It reads the FoxIO expected-output file
into a map of stream to method to occurrence, and it builds the same shape from the
fingerprints ja4plus produces. A raw key, such as `JA4_r`, names its own method, so the
suite compares a raw form the same way it compares a hashed form.

The suite holds three groups of test:

- `TestConformanceIndex` checks the index itself. It needs no vector.
- `test_the_produced_fingerprint_equals_the_reference` compares one value.
- `test_the_produced_occurrence_keys_equal_the_reference` compares the occurrence keys
  of one method on one vector. It names an extra occurrence key and a missing one, and
  it reports a method that the vector does not exercise as not applicable.

The vectors are committed under `tests/foxio_vectors`, so this suite needs no network
access. To move the vectors to a newer upstream commit, run
`python tests/download_test_vectors.py` by hand.

`tests/foxio_deviations.json` holds the register of known deviations. A case the
register names carries `pytest.mark.xfail(strict=True)`, so it reports as `xfailed`
while it fails and fails the suite the moment it passes. A failing case the register
does not name fails normally. `tests/foxio_deviations.py` documents how to add an
entry, how to remove one, and how to measure a new baseline.

`tests/foxio_vector_manifest.json` names every vector the suite expects, and the number
of cases each one carries. A vector that disappears fails the suite by name.
`tests/foxio_manifest.py` documents how to add a vector.

`tests/generate_foxio_baseline.py` writes both files from a measurement.

Run with: pytest -m spec_validation -v
"""

import json
import logging
from pathlib import Path

import pytest

from tests.conformance_index import (
    FINGERPRINTER_METHODS,
    RAW_METHODS,
    _connection_identity,
    index_expected,
    index_produced,
    method_and_occurrence,
    method_and_value,
    stream_identity,
)
from tests.foxio_deviations import load_register, lookup, occurrence_key, value_key, zeek_key
from tests.foxio_manifest import compare, load_manifest
from tests.wireshark_reference import dissector_path, index_dissector
from tests.zeek_ja4_reference import BASELINES as ZEEK_BASELINES
from tests.zeek_ja4_reference import baseline_values
from tests.zeek_ja4_reference import captures as zeek_captures

logger = logging.getLogger(__name__)

VECTORS_DIR = Path(__file__).parent / "foxio_vectors"

# The methods this suite reports on every vector. A method that a vector does not
# exercise is reported as not applicable, so the report separates it from a pass.
REPORTED_METHODS = (
    "JA4",
    "JA4D",
    "JA4D6",
    "JA4H",
    "JA4L-C",
    "JA4L-S",
    "JA4S",
    "JA4SSH",
    "JA4T",
    "JA4TS",
    "JA4X",
)

# The methods whose reference is the frozen FoxIO Python file of the pin `16b96d95`. The
# maintainer ruled on 2026-12-01 that the Zeek baselines decide the JA4 value, and that
# the frozen value stays where no Zeek baseline holds one. No Zeek baseline names a
# connection or holds a raw form, so every case of these methods reads the frozen file.
# The suite names each such case a record of the deleted FoxIO Python and Rust code.
FROZEN_METHODS = ("JA4", "JA4_o", "JA4_r", "JA4_ro")

# The capture file suffixes of the vector set.
CAPTURE_SUFFIXES = (".pcap", ".pcapng", ".cap")


def have_vectors():
    return VECTORS_DIR.exists() and any(VECTORS_DIR.glob("*.pcap*"))


# The register of known deviations. The suite reads it once, at collection.
DEVIATIONS = load_register()


def _deviation_marks(key):
    """Return the marks one case carries, given its register key.

    A registered case carries `xfail(strict=True)`, so it reports as `xfailed` while it
    fails and fails the suite the moment it passes.
    """
    deviation = lookup(DEVIATIONS, key)
    if deviation is None:
        return ()
    return (pytest.mark.xfail(reason=deviation.reason(), strict=True),)


def _load_expected(json_path):
    """Return the expected records from a FoxIO expected-output file."""
    with open(json_path) as handle:
        return json.load(handle)


def _frozen_path(pcap_path):
    """Return the path of the frozen FoxIO Python file of one capture."""
    return VECTORS_DIR / "{}.json".format(pcap_path.name)


# ---------------------------------------------------------------------------
# The reference of one capture
# ---------------------------------------------------------------------------


def _frozen_streams(pcap_path):
    """Return the streams of the frozen file, with the JA4 methods alone.

    The frozen file of the pin `16b96d95` decides the four JA4 methods and no other
    method. The dissector decides every other method.
    """
    path = _frozen_path(pcap_path)
    if not path.is_file():
        return {}
    streams = index_expected(_load_expected(path))
    for stream in streams.values():
        stream.methods = {
            method: occurrences
            for method, occurrences in stream.methods.items()
            if method in FROZEN_METHODS
        }
    return streams


def _reference_streams(pcap_path):
    """Return every reference stream of one capture: the frozen JA4 file and the dissector.

    The two sources name disjoint methods. Where both hold one stream, the adapter takes
    the index and the port of the frozen file, so the two keys agree.

    Args:
        pcap_path: The path of the capture.

    Returns:
        A map of stream identity to ReferenceStream.
    """
    streams = _frozen_streams(pcap_path)
    for identity, stream in index_dissector(pcap_path.name, pcap_path).items():
        known = streams.get(identity)
        if known is None:
            streams[identity] = stream
        else:
            known.methods.update(stream.methods)
            known.frames = stream.frames
    return streams


def _has_reference(pcap_path):
    """Return True when a frozen file, a dissector file or a Zeek baseline reads the capture."""
    return (
        _frozen_path(pcap_path).is_file()
        or dissector_path(pcap_path.name).is_file()
        or pcap_path.name in zeek_captures()
    )


# ---------------------------------------------------------------------------
# Test parameters
# ---------------------------------------------------------------------------


def _vector_files():
    """Return the path of every capture that a reference reads."""
    if not have_vectors():
        return []
    return [
        path
        for path in sorted(VECTORS_DIR.iterdir())
        if path.suffix in CAPTURE_SUFFIXES and path.is_file() and _has_reference(path)
    ]


def _vector_params():
    """Return one parameter set for every vector."""
    return [pytest.param(pcap_path, id=pcap_path.name) for pcap_path in _vector_files()]


def _value_params(frozen):
    """Return one parameter set for every reference (vector, stream, method, occurrence).

    Args:
        frozen: True for the cases of the frozen JA4 file, and False for the cases of the
            dissector.
    """
    params = []
    for pcap_path in _vector_files():
        streams = _reference_streams(pcap_path)
        for stream in sorted(streams.values(), key=lambda item: (str(item.index), item.label)):
            for method in sorted(stream.methods):
                if (method in FROZEN_METHODS) != frozen:
                    continue
                for occurrence, expected in sorted(stream.methods[method].items()):
                    key = value_key(
                        pcap_path.name, stream.index, stream.src_port, method, occurrence
                    )
                    params.append(
                        pytest.param(
                            pcap_path,
                            stream,
                            method,
                            occurrence,
                            expected,
                            id="{}-stream{}:{}-{}.{}".format(
                                pcap_path.name,
                                stream.index,
                                stream.src_port,
                                method,
                                occurrence,
                            ),
                            marks=_deviation_marks(key),
                        )
                    )
    return params


def _all_value_params():
    """Return the value parameter sets of both sources."""
    return _value_params(frozen=True) + _value_params(frozen=False)


def _zeek_params():
    """Return one parameter set for every line of every Zeek JA4 baseline."""
    params = []
    for name, (capture, _) in sorted(ZEEK_BASELINES.items()):
        seen = {}
        for method, value in baseline_values(name):
            seen[method] = seen.get(method, 0) + 1
            key = zeek_key(capture, name, method, seen[method])
            params.append(
                pytest.param(
                    capture,
                    name,
                    method,
                    seen[method],
                    value,
                    id="{}-{}-{}.{}".format(capture, name, method, seen[method]),
                    marks=_deviation_marks(key),
                )
            )
    return params


def _method_params():
    """Return one parameter set for every (vector, method) pair the suite reports."""
    params = []
    for pcap_path in _vector_files():
        streams = _reference_streams(pcap_path)
        methods = set(REPORTED_METHODS)
        for stream in streams.values():
            methods.update(stream.methods)
        for method in sorted(methods):
            params.append(
                pytest.param(
                    pcap_path,
                    method,
                    id="{}-{}".format(pcap_path.name, method),
                    marks=_deviation_marks(occurrence_key(pcap_path.name, method)),
                )
            )
    return params


def _occurrence_keys(streams_methods, method, label_of):
    """Return the set of "<stream label>/<method>.<n>" keys for one method."""
    keys = set()
    for identity, methods in streams_methods.items():
        occurrences = methods.get(method)
        if not occurrences:
            continue
        for occurrence in occurrences:
            keys.add("{}/{}.{}".format(label_of(identity), method, occurrence))
    return keys


# ---------------------------------------------------------------------------
# The index itself
# ---------------------------------------------------------------------------


@pytest.mark.spec_validation
class TestConformanceIndex:
    """Check the index that the conformance comparison depends on."""

    def test_the_stream_identity_ignores_the_direction(self):
        client = stream_identity("10.0.0.1", "1234", "10.0.0.2", 443)
        server = stream_identity("10.0.0.2", 443, "10.0.0.1", "1234")
        assert client == server

    def test_the_stream_identity_separates_two_ports(self):
        first = stream_identity("10.0.0.1", "1234", "10.0.0.2", 443)
        second = stream_identity("10.0.0.1", "1235", "10.0.0.2", 443)
        assert first != second

    def test_the_key_reader_reads_the_occurrence_counter(self):
        assert method_and_occurrence("JA4SSH.2") == ("JA4SSH", 2)

    def test_the_key_reader_reports_no_counter_on_a_plain_key(self):
        assert method_and_occurrence("JA4L-C") == ("JA4L-C", None)

    def test_the_key_reader_reads_a_raw_form(self):
        assert method_and_occurrence("JA4_r.1") == ("JA4_r", 1)
        assert method_and_occurrence("JA4_ro.1") == ("JA4_ro", 1)
        assert method_and_occurrence("JA4_o.1") == ("JA4_o", 1)
        assert method_and_occurrence("JA4S_r") == ("JA4S_r", None)
        assert method_and_occurrence("JA4H_ro") == ("JA4H_ro", None)

    def test_the_key_reader_rejects_a_key_that_names_no_method(self):
        assert method_and_occurrence("domain") is None
        assert method_and_occurrence("ssh_extras") is None

    def test_the_index_holds_one_stream_for_both_directions(self):
        records = [
            {
                "stream": 0,
                "src": "10.0.0.1",
                "srcport": "1234",
                "dst": "10.0.0.2",
                "dstport": "443",
                "JA4H": "ge11nn020000_aaa_bbb_ccc",
            },
            {
                "stream": 0,
                "src": "10.0.0.2",
                "srcport": "443",
                "dst": "10.0.0.1",
                "dstport": "1234",
                "JA4H": "ge11nn020000_ddd_eee_fff",
            },
        ]
        streams = index_expected(records)
        assert len(streams) == 1
        stream = next(iter(streams.values()))
        assert stream.methods["JA4H"] == {
            1: "ge11nn020000_aaa_bbb_ccc",
            2: "ge11nn020000_ddd_eee_fff",
        }

    def test_the_index_keeps_the_occurrence_counter_of_the_reference(self):
        records = [
            {
                "stream": 3,
                "src": "10.0.0.1",
                "srcport": "1234",
                "dst": "10.0.0.2",
                "dstport": "22",
                "JA4SSH.1": "c36s36_c76s124_c0s0",
                "JA4SSH.2": "c36s36_c77s123_c0s0",
            }
        ]
        streams = index_expected(records)
        stream = next(iter(streams.values()))
        assert stream.index == 3
        assert stream.methods["JA4SSH"] == {
            1: "c36s36_c76s124_c0s0",
            2: "c36s36_c77s123_c0s0",
        }

    def test_the_index_holds_a_raw_form(self):
        records = [
            {
                "stream": 0,
                "src": "10.0.0.1",
                "srcport": "1234",
                "dst": "10.0.0.2",
                "dstport": "443",
                "JA4.1": "t13d1715h2_5b57614c22b0_3d5424432f57",
                "JA4_r.1": "t13d1715h2_002f,0035_0005,000a_0403",
            }
        ]
        streams = index_expected(records)
        stream = next(iter(streams.values()))
        assert set(stream.methods) == {"JA4", "JA4_r"}
        assert stream.methods["JA4_r"] == {1: "t13d1715h2_002f,0035_0005,000a_0403"}

    def test_the_raw_method_map_names_only_a_key_the_reference_publishes(self):
        # The frozen FoxIO Python file publishes the three raw JA4 keys. The dissector
        # publishes the other four: `ja4.ja4s_r`, `ja4.ja4h_r`, `ja4.ja4h_ro` and
        # `ja4.ja4x_r`. `wireshark/test/generate-output-files.sh` at FoxIO `aaf2113` names
        # each one. #267 decided that this project publishes `JA4X_r`.
        published = {"JA4_r", "JA4_ro", "JA4_o", "JA4S_r", "JA4H_r", "JA4H_ro", "JA4X_r"}
        named = {method for pairs in RAW_METHODS.values() for method, _ in pairs}
        assert named == published

    def test_the_suite_reports_both_JA4L_methods(self):
        assert "JA4L-C" in FINGERPRINTER_METHODS
        assert "JA4L-S" in FINGERPRINTER_METHODS

    def test_the_connection_reader_reads_a_JA4SSH_connection_key(self):
        identity = _connection_identity("172.16.225.48:57377-54.160.114.75:22")
        assert identity == stream_identity("172.16.225.48", "57377", "54.160.114.75", "22")

    def test_the_connection_reader_reads_a_JA4L_connection_key(self):
        identity = _connection_identity("udp_172.16.224.1:53_172.16.225.48:60983")
        assert identity == stream_identity("172.16.224.1", "53", "172.16.225.48", "60983")

    def test_the_connection_reader_reads_a_JA4L_connection_key_of_two_IPv6_addresses(self):
        identity = _connection_identity("tcp_2001:db8::1:443_2001:db8::2:51000")
        assert identity == stream_identity("2001:db8::1", "443", "2001:db8::2", "51000")

    def test_the_value_reader_strips_the_JA4L_method_prefix(self):
        assert method_and_value("JA4L", "JA4L-S=21105_64") == ("JA4L-S", "21105_64")
        assert method_and_value("JA4L", "JA4L-C=1_64") == ("JA4L-C", "1_64")

    def test_the_value_reader_keeps_a_value_that_carries_no_prefix(self):
        assert method_and_value("JA4SSH", "c36s36_c76s124_c0s0") == (
            "JA4SSH",
            "c36s36_c76s124_c0s0",
        )

    def test_the_index_names_the_stream_in_its_label(self):
        records = [
            {
                "stream": 7,
                "src": "10.0.0.1",
                "srcport": "1234",
                "dst": "10.0.0.2",
                "dstport": "443",
                "JA4.1": "t13d1715h2_5b57614c22b0_3d5424432f57",
            }
        ]
        stream = next(iter(index_expected(records).values()))
        assert "stream=7" in stream.label
        assert "10.0.0.1:1234" in stream.label
        assert "10.0.0.2:443" in stream.label


# ---------------------------------------------------------------------------
# The comparison against the FoxIO reference
# ---------------------------------------------------------------------------


@pytest.mark.spec_validation
@pytest.mark.skipif(not have_vectors(), reason="FoxIO test vectors not downloaded")
def test_the_produced_index_holds_every_raw_form_ja4plus_computes():
    """Read the raw keys of one vector out of the produced index.

    `tls-alpn-h2.pcap` carries one client hello and one server hello,
    `http1-with-cookies.pcapng` carries one HTTP request, and `https-connect.pcap`
    carries two certificates, so the three exercise every raw key ja4plus computes.
    """
    methods = set()
    for vector in ("tls-alpn-h2.pcap", "http1-with-cookies.pcapng", "https-connect.pcap"):
        for values in index_produced(VECTORS_DIR / vector).values():
            methods.update(values)
    assert {"JA4_r", "JA4_ro", "JA4_o", "JA4S_r", "JA4H_r", "JA4H_ro", "JA4X_r"} <= methods


@pytest.mark.spec_validation
@pytest.mark.skipif(not have_vectors(), reason="FoxIO test vectors not downloaded")
def test_the_suite_collects_one_case_for_every_raw_key_of_the_reference():
    """Fail when a raw key a reference publishes carries no case.

    The frozen FoxIO Python file publishes the three raw JA4 keys. The dissector publishes
    `ja4.ja4s_r`, `ja4.ja4h_r`, `ja4.ja4h_ro` and `ja4.ja4x_r`. A raw form no case reads
    is a value this project never compares, which is the defect #121 records.
    """
    collected = {
        method
        for _, _, method, _, _ in (param.values for param in _all_value_params())
        if "_" in method
    }
    assert collected == {"JA4_r", "JA4_ro", "JA4_o", "JA4S_r", "JA4H_r", "JA4H_ro", "JA4X_r"}


def _compare_one_value(pcap_path, stream, method, occurrence, expected):
    """Fail when ja4plus produces a different value at one occurrence of one stream."""
    produced = index_produced(pcap_path).get(stream.identity, {}).get(method, ())
    frame = getattr(stream, "frames", {}).get((method, occurrence))
    where = "" if frame is None else " frame {}".format(frame)
    if len(produced) < occurrence:
        pytest.fail(
            "{} {}{} {}.{}: expected={!r} produced=<none>, {} produced {} value(s) "
            "on this stream".format(
                pcap_path.name,
                stream.label,
                where,
                method,
                occurrence,
                expected,
                method,
                len(produced),
            )
        )

    actual = produced[occurrence - 1]
    if actual != expected:
        pytest.fail(
            "{} {}{} {}.{}: expected={!r} produced={!r}".format(
                pcap_path.name, stream.label, where, method, occurrence, expected, actual
            )
        )


@pytest.mark.spec_validation
@pytest.mark.skipif(not have_vectors(), reason="FoxIO test vectors not downloaded")
@pytest.mark.parametrize("pcap_path,stream,method,occurrence,expected", _value_params(frozen=False))
def test_the_produced_fingerprint_equals_the_reference(
    pcap_path, stream, method, occurrence, expected
):
    """Compare one occurrence of one method on one stream against the dissector.

    `tests/wireshark_reference.py` maps each dissector frame to its stream, and it numbers
    the values of one method on one stream in frame order.
    """
    _compare_one_value(pcap_path, stream, method, occurrence, expected)


@pytest.mark.spec_validation
@pytest.mark.skipif(not have_vectors(), reason="FoxIO test vectors not downloaded")
@pytest.mark.parametrize("pcap_path,stream,method,occurrence,expected", _value_params(frozen=True))
def test_the_produced_fingerprint_equals_the_frozen_record(
    pcap_path, stream, method, occurrence, expected
):
    """Compare one JA4 value against the record of the deleted FoxIO Python code.

    FoxIO commit `a9fcfd21` deleted `python/` and `rust/`. The frozen file of the pin
    `16b96d95` stays the reference for a JA4 value that no Zeek baseline holds, by the
    ruling of 2026-12-01.
    """
    _compare_one_value(pcap_path, stream, method, occurrence, expected)


@pytest.mark.spec_validation
@pytest.mark.skipif(not have_vectors(), reason="FoxIO test vectors not downloaded")
@pytest.mark.parametrize("capture,baseline,method,line,expected", _zeek_params())
def test_the_produced_values_hold_the_zeek_baseline_value(
    capture, baseline, method, line, expected
):
    """Fail when ja4plus produces a Zeek baseline value fewer times than the baseline holds.

    A baseline is sorted and names no connection, so line `n` asks for the value as many
    times as lines 1 to `n` hold it.
    """
    lines = [value for name, value in baseline_values(baseline) if name == method]
    wanted = lines[:line].count(expected)
    produced = [
        value
        for methods in index_produced(VECTORS_DIR / capture).values()
        for value in methods.get(method, ())
    ]
    if produced.count(expected) < wanted:
        pytest.fail(
            "{} {} {} line {}: the baseline holds {!r} {} time(s) up to this line, and "
            "ja4plus produces it {} time(s)".format(
                capture, baseline, method, line, expected, wanted, produced.count(expected)
            )
        )


@pytest.mark.spec_validation
@pytest.mark.skipif(not have_vectors(), reason="FoxIO test vectors not downloaded")
@pytest.mark.parametrize("pcap_path,method", _method_params())
def test_the_produced_occurrence_keys_equal_the_reference(pcap_path, method):
    """Compare the occurrence keys of one method on one vector against the reference.

    A vector that produces more fingerprints than the reference fails, and the failure
    names the extra occurrence keys. A vector that exercises the method nowhere is
    reported as not applicable.
    """
    streams = _reference_streams(pcap_path)
    produced = index_produced(pcap_path)

    labels = {identity: stream.label for identity, stream in streams.items()}

    def label_of(identity):
        return labels.get(identity, _unlabelled(identity))

    expected_methods = {identity: stream.methods for identity, stream in streams.items()}
    expected_keys = _occurrence_keys(expected_methods, method, label_of)
    produced_keys = _occurrence_keys(
        {
            identity: {name: dict(enumerate(values, start=1)) for name, values in methods.items()}
            for identity, methods in produced.items()
        },
        method,
        label_of,
    )

    # A capture that only a Zeek baseline reads holds no stream key. The baseline names no
    # connection, so the comparison reads the count of values and never the key. #828 adds
    # the first such case, `dtls-udp.pcap`.
    zeek_count = _zeek_value_count(pcap_path.name, method)
    if not expected_keys and zeek_count:
        if len(produced_keys) != zeek_count:
            pytest.fail(
                "{} {}: the Zeek baseline holds {} value(s), and ja4plus produces {}".format(
                    pcap_path.name, method, zeek_count, len(produced_keys)
                )
            )
        return

    if not expected_keys and not produced_keys:
        pytest.skip(
            "not applicable: {} holds no {} value and ja4plus produces none".format(
                pcap_path.name, method
            )
        )

    extra = sorted(produced_keys - expected_keys)
    missing = sorted(expected_keys - produced_keys)
    if extra or missing:
        pytest.fail(
            "{} {}: {} extra occurrence key(s) {}; {} missing occurrence key(s) {}".format(
                pcap_path.name, method, len(extra), extra, len(missing), missing
            )
        )


def _zeek_value_count(capture, method):
    """Return how many values of one method the Zeek baselines of a capture hold."""
    return sum(
        1
        for name, (baseline_capture, _) in ZEEK_BASELINES.items()
        if baseline_capture == capture
        for baseline_method, _ in baseline_values(name)
        if baseline_method == method
    )


def _unlabelled(identity):
    """Return a label for a stream that the reference does not hold."""
    if identity is None:
        return "stream=? address unknown"
    (first_host, first_port), (second_host, second_port) = identity
    return "stream=? {}:{} -> {}:{}".format(first_host, first_port, second_host, second_port)


@pytest.mark.spec_validation
@pytest.mark.skipif(not have_vectors(), reason="FoxIO test vectors not downloaded")
@pytest.mark.parametrize("pcap_path", _vector_params())
def test_the_vector_is_readable(pcap_path):
    """Read the capture and every expected-output file of one vector."""
    from scapy.all import rdpcap

    packets = rdpcap(str(pcap_path))
    assert len(packets) > 0, "No packets in {}".format(pcap_path.name)

    # FoxIO ships an empty array for a capture that a reference produces no fingerprint
    # for, such as `tls12.pcap` under the dissector. That file is still a valid vector,
    # so an empty array is not a defect.
    for path in (_frozen_path(pcap_path), dissector_path(pcap_path.name)):
        if path.is_file():
            assert isinstance(_load_expected(path), list), "{} is not a list".format(path)


@pytest.mark.spec_validation
def test_the_suite_collects_at_least_one_vector():
    """Fail when no vector is available, because an empty suite proves nothing."""
    assert have_vectors(), "No FoxIO vector under {}".format(VECTORS_DIR)
    assert _vector_files(), "No capture and expected-output pair under {}".format(VECTORS_DIR)


def _collected_case_counts():
    """Return the number of test cases the suite collected for each vector."""
    counts = {}
    for param in _all_value_params():
        counts[param.values[0].name] = counts.get(param.values[0].name, 0) + 1
    for param in _zeek_params():
        counts[param.values[0]] = counts.get(param.values[0], 0) + 1
    for param in _method_params():
        counts[param.values[0].name] = counts.get(param.values[0].name, 0) + 1
    return counts


@pytest.mark.spec_validation
def test_the_collected_vector_set_equals_the_manifest():
    """Fail when a vector is absent, is new, or carries a different number of cases.

    The suite builds its cases from the files it finds, so a deleted capture takes its
    cases away and the suite still reports green. The manifest names every vector the
    suite expects, which makes a vector that disappears as loud as a vector that
    mismatches. The deviation register does not close the same gap, because it names
    only a case that fails today.
    """
    differences = compare(load_manifest(), _collected_case_counts())
    assert not differences, (
        "the vector set differs from tests/foxio_vector_manifest.json:\n{}".format(
            "\n".join(differences)
        )
    )


def collected_register_keys():
    """Return every register key the cases of this module carry.

    `tests/test_foxio_rust_parity.py` reads this set, because it keys its JA4X cases into
    the same register and one entry that matches a case of each module marks both.

    Returns:
        A set of register keys, in both key forms.
    """
    keys = {
        value_key(pcap_path.name, stream.index, stream.src_port, method, occurrence)
        for pcap_path, stream, method, occurrence, _ in (
            param.values for param in _all_value_params()
        )
    }
    keys.update(
        occurrence_key(pcap_path.name, method)
        for pcap_path, method in (param.values for param in _method_params())
    )
    keys.update(
        zeek_key(capture, baseline, method, line)
        for capture, baseline, method, line, _ in (param.values for param in _zeek_params())
    )
    return keys


@pytest.mark.spec_validation
@pytest.mark.skipif(not have_vectors(), reason="FoxIO test vectors not downloaded")
def test_the_register_key_of_every_case_is_unique():
    """Fail when two cases share one register key.

    One entry that matches two cases marks both, so a fix to one of them cannot report
    itself. The register needs one key for each case.
    """
    keys = [
        value_key(pcap_path.name, stream.index, stream.src_port, method, occurrence)
        for pcap_path, stream, method, occurrence, _ in (
            param.values for param in _all_value_params()
        )
    ]
    duplicates = sorted({key for key in keys if keys.count(key) > 1})
    assert not duplicates, "two cases share one register key: {}".format(duplicates)


@pytest.mark.spec_validation
def test_every_register_entry_matches_a_collected_case():
    """Fail when the register holds a key that no collected case carries.

    A deleted vector drops its cases from the suite. Without this check the suite still
    reports green, and the deviations of that vector stop being measured. An entry that
    matches nothing is also what a landed fix leaves behind when it removes a case.

    `tests/test_foxio_rust_parity.py` keys its JA4T cases and one JA4X stream into the
    same register, and `tests/test_foxio_wireshark_ja4ts.py` keys its JA4TS cases into it,
    so the check reads all three lists. An entry of either module matches no case of this
    one.
    """
    from tests.test_foxio_rust_parity import register_keys
    from tests.test_foxio_wireshark_ja4ts import register_keys as wireshark_register_keys

    collected = set(collected_register_keys())
    collected.update(register_keys())
    collected.update(wireshark_register_keys())
    orphans = sorted(set(DEVIATIONS) - collected)
    assert not orphans, "{} register entr(ies) match no collected case: {}".format(
        len(orphans), orphans
    )


@pytest.mark.spec_validation
def test_every_register_entry_names_an_issue():
    """Fail when an entry names no issue, because a deviation with no owner is never fixed."""
    for key, deviation in DEVIATIONS.items():
        assert deviation.issue > 0, "{} names no issue".format(key)
