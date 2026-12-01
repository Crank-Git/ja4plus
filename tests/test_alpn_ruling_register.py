"""Tests that the divergence register records the JA4 ALPN ruling of 2026-11-30.

**The maintainer ruled on 2026-11-30, under #811, to follow the FoxIO rule.** If either end
byte of the first ALPN value is not ASCII alphanumeric, the value writes the high hex digit
of the first byte and the low hex digit of the last byte. The ruling reverses #789, and it
reverses the rulings of 2026-08-10 (#522) and 2026-08-07 (#162) for a control byte.

**A ruling that lives only in a closed issue is a ruling the next reader reverses by
accident.** These cases hold the register to the record. A later edit that drops the
ruling fails a case here rather than passing quietly.

#141 holds the measurement of the disputed inputs, #162 and #522 record the first readings,
#789 records the second ruling, and #811 records this one. `tests/foxio_deviations.json`
holds 28 entries under #811, four entries of stream 6 under #162, and none under #789. A
case below reads each count.

These cases read prose and one JSON record. They import nothing from `ja4plus` and they
produce no fingerprint.
"""

import json
from pathlib import Path
import re
from typing import Dict, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent

SPECIFICATION = REPO_ROOT / "docs" / "specs" / "spec.md"

DEVIATIONS = REPO_ROOT / "tests" / "foxio_deviations.json"

# The heading of the register, and the line that closes it. The register is the last table
# of the parity section, and the citation below it names the port.
REGISTER_HEADING = "### Divergence register"
REGISTER_END = "Verified against: https://github.com/Crank-Git/ja4plus-go"

# The header row and the separator row of the register. Neither one records a divergence.
REGISTER_HEADER = "| Item |"
REGISTER_SEPARATOR = re.compile(r"^\|[\s\-|]+\|$")

# The register held this many rows before #522 added one. **An aggregate over an empty set
# passes**, so a reader that found no row would satisfy every case below.
MINIMUM_REGISTER_ROWS = 30

# The first cell of the row that records the ruling.
RULING_ITEM = "JA4 ALPN value for an end byte that is not ASCII alphanumeric"

# The date the maintainer ruled, and the issue that records the ruling.
RULING_DATE = "2026-11-30"
RULING_ISSUE = "#811"

# The sentence that states the reversal.
REVERSAL = "the ruling reverses #789"

# The issues that hold the earlier readings, and each one the row must name.
EARLIER_ISSUES = ("#127", "#141", "#162", "#522", "#789")

# The rule itself, and the FoxIO commit that applies it.
RULE = "high hex digit of the first byte and the low hex digit of the last byte"
FOXIO_COMMIT = "aaf21130"

# The condition of the superseded rows. **No row may state it as live.** The ruling of #811
# replaced the printable range with the alphanumeric test.
SUPERSEDED_RANGE = "0x20-0x7E"

# The count of entries of `tests/foxio_deviations.json` under each issue. Streams 0 to 5
# of `alpn-condition.pcap` hold 24, and `tls-non-ascii-alpn.pcapng` holds 4.
HEX_FORM_ISSUE = 811
HEX_FORM_ENTRIES = 28
ONE_BYTE_ISSUE = 162
ONE_BYTE_ENTRIES = 4
SUPERSEDED_ISSUE = 789


def _register_rows() -> Dict[str, str]:
    """Return the divergence register of the specification, keyed by the first cell.

    Returns:
        The whole text of each row, keyed by the item the row names.

    Raises:
        AssertionError: The page holds no register, or the register holds fewer rows than
            the recorded floor.
    """
    page = SPECIFICATION.read_text(encoding="utf-8")
    assert REGISTER_HEADING in page, f"the specification holds no {REGISTER_HEADING!r}"
    section = page[page.index(REGISTER_HEADING) : page.index(REGISTER_END)]
    rows = {}
    for line in section.splitlines():
        if not line.startswith("|") or line.startswith(REGISTER_HEADER):
            continue
        if REGISTER_SEPARATOR.match(line):
            continue
        rows[line.split("|")[1].strip()] = line
    assert len(rows) >= MINIMUM_REGISTER_ROWS, (
        f"the reader found {len(rows)} register rows, and the floor is {MINIMUM_REGISTER_ROWS}"
    )
    return rows


def _row(item: str) -> str:
    """Return one row of the divergence register.

    Args:
        item: The text of the first cell of the row.

    Returns:
        The whole text of the row.

    Raises:
        AssertionError: The register holds no row that names the item.
    """
    rows = _register_rows()
    assert item in rows, f"the divergence register holds no row named {item!r}"
    return rows[item]


def _entries_that_name(issue: int) -> Sequence[str]:
    """Return every deviation key whose entry names one issue.

    Args:
        issue: The issue number the entry records.

    Returns:
        The keys, sorted.
    """
    register = json.loads(DEVIATIONS.read_text(encoding="utf-8"))
    return sorted(key for key, entry in register.items() if entry.get("issue") == issue)


def test_the_register_holds_a_row_for_the_alpn_ruling() -> None:
    """The divergence register names the JA4 ALPN form the ruling covers."""
    _row(RULING_ITEM)


def test_the_register_states_the_rule_of_the_ruling() -> None:
    """The register states the hex digits that an end byte that is not alphanumeric writes."""
    assert RULE in _row(RULING_ITEM), f"the ruling row holds no {RULE!r}"


def test_the_register_states_the_date_and_the_issue_of_the_ruling() -> None:
    """The register names the date the maintainer ruled, and the issue that holds it."""
    row = _row(RULING_ITEM)
    assert RULING_DATE in row, f"the ruling row names no date {RULING_DATE}"
    assert RULING_ISSUE in row, f"the ruling row cites no {RULING_ISSUE}"


def test_the_register_states_the_reversal_of_789() -> None:
    """The register states that the ruling reverses #789."""
    assert REVERSAL in _row(RULING_ITEM), f"the ruling row holds no {REVERSAL!r}"


def test_the_register_names_the_foxio_commit_that_applies_the_rule() -> None:
    """The register names the FoxIO commit that holds the rule in code."""
    assert FOXIO_COMMIT in _row(RULING_ITEM), f"the ruling row names no {FOXIO_COMMIT}"


def test_the_register_cites_every_earlier_reading() -> None:
    """The register names each issue whose reading the ruling replaces."""
    row = _row(RULING_ITEM)
    for issue in EARLIER_ISSUES:
        assert issue in row, f"the ruling row cites no {issue}"


def test_no_alpn_row_states_the_printable_range_as_the_condition() -> None:
    """The register holds no row of the superseded rule, which tested the printable range."""
    for item, line in _register_rows().items():
        if item.startswith("JA4 ALPN"):
            assert SUPERSEDED_RANGE not in line, (
                f"the row named {item!r} states the range {SUPERSEDED_RANGE}, which #811 replaced"
            )


def test_the_deviation_register_holds_the_entries_of_the_ruling() -> None:
    """The deviation register holds 28 entries under #811."""
    entries = _entries_that_name(HEX_FORM_ISSUE)
    assert len(entries) == HEX_FORM_ENTRIES, (
        f"the deviation register holds {len(entries)} entries that name #{HEX_FORM_ISSUE}, "
        f"and the ruling recorded {HEX_FORM_ENTRIES}"
    )


def test_the_one_byte_entries_stay_under_162() -> None:
    """The four entries of stream 6, the one byte `h`, keep the ruling of #162."""
    entries = _entries_that_name(ONE_BYTE_ISSUE)
    assert len(entries) == ONE_BYTE_ENTRIES, (
        f"the deviation register holds {len(entries)} entries that name #{ONE_BYTE_ISSUE}, "
        f"and the ruling recorded {ONE_BYTE_ENTRIES}"
    )


def test_no_entry_of_the_deviation_register_names_the_superseded_789() -> None:
    """#811 moved every entry of #789, so no entry names it."""
    assert _entries_that_name(SUPERSEDED_ISSUE) == []
