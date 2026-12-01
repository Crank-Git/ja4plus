"""Read the FoxIO Zeek baselines that decide the JA4 value.

The maintainer ruled on 2026-12-01 that the Zeek baselines at FoxIO commit
`aaf2113031b76e98642355b69bf83799c3e6b9af` decide the JA4 value, and #814 records the
ruling. Three baselines hold a JA4 value. `tests/foxio_vectors/zeek_baseline/` holds a copy
of each one, without change.

| Baseline | Capture | Columns |
|---|---|---|
| `tests.ja4-tls` | `tls-handshake.pcapng` | `ja4` |
| `tests.ja4-tls-grease` | `sigalg-grease.pcapng` | `ja4` |
| `tests.ja4-dtls` | `dtls-udp.pcap` | `ja4`, `ja4s` |

The `@TEST-EXEC` lines of `zeek/testing/tests/<name>.zeek` name the capture and the
columns. Each one runs `zeek-cut` and then `sort`, so a baseline holds one sorted line for
each connection and names no connection. The suite therefore compares the multiset of the
values, and it never compares a stream.

No baseline holds `ja4_r`, `ja4_o` or `ja4_ro`. The frozen FoxIO Python file of the pin
`16b96d95` therefore decides every raw JA4 form, and the suite marks each such case as a
record of the deleted code.
"""

from pathlib import Path

BASELINE_DIR = Path(__file__).parent / "foxio_vectors" / "zeek_baseline"

# The capture and the columns of each baseline, in column order. The `@TEST-EXEC` lines of
# the FoxIO test scripts at the pin state both.
BASELINES = {
    "tests.ja4-tls": ("tls-handshake.pcapng", ("JA4",)),
    "tests.ja4-tls-grease": ("sigalg-grease.pcapng", ("JA4",)),
    "tests.ja4-dtls": ("dtls-udp.pcap", ("JA4", "JA4S")),
}

# The first line of every btest baseline. It holds no value.
HEADER_PREFIX = "#"

# Zeek writes this text for a field that holds no value.
UNSET_FIELD = "-"


def baseline_values(name):
    """Return the values of one baseline, as a list of (method, value) in line order.

    Args:
        name: The baseline name, such as `tests.ja4-tls`.

    Returns:
        A list of pairs. A field that holds the Zeek unset marker adds no pair. A line
        that holds a different number of columns from the baseline adds no pair.
    """
    _, methods = BASELINES[name]
    path = BASELINE_DIR / name / "output"
    values = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith(HEADER_PREFIX):
            continue
        fields = line.split("\t")
        if len(fields) != len(methods):
            continue
        for method, value in zip(methods, fields):
            if value != UNSET_FIELD:
                values.append((method, value))
    return values


def captures():
    """Return a map of capture name to the baseline names that read it."""
    result = {}
    for name, (capture, _) in BASELINES.items():
        result.setdefault(capture, []).append(name)
    return result
