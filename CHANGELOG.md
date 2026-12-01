# Changelog

All notable changes to ja4plus are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- **JA4 and JA4S read DTLS, and the JA4H method code follows the dissector table**
  (#828, #838, #830). Round
  275. JA4 and JA4S read a DTLS ClientHello and ServerHello over UDP and write the protocol
  character `d`, so `dtls-udp.pcap` writes `dd1i440200_49bcda3e7ebf_18d1e47e0978` and
  `dd10300_0035_cef8820c8f19` (#828). A fragmented DTLS handshake is reassembled in a bounded
  state table. **The maintainer ruled on 2026-12-01 that the DTLS version compares
  numerically**, as every FoxIO tool does, so a client that offers DTLS 1.3 and 1.2 writes
  `d2`. The JA4H method code follows the 43-method table of the dissector, and a method
  outside the table writes `00` (#838). **Fingerprint values moved:** JA4 and JA4S on DTLS
  traffic, where `ja4plus` wrote nothing before, and JA4H on a method such as `PROPFIND`, which
  now writes `pf`. No vector JA4H value moved. The six rulings that rested on the deleted
  FoxIO code each cite the dissector or the Zeek package (#830). The register holds 346
  keys. The conformance suite reports 2121 passed, 297 skipped and 346 xfailed before this
  round, and 2123 passed, 295 skipped and 346 xfailed after it.

- **JA4H, JA4L and JA4SSH match the FoxIO dissector where both FoxIO references agree**
  (#823, #825, #826, #827). Round
  274. The raw JA4H value writes the cookie part on every request, so a request with no
  cookie ends in `__` (#823). **The maintainer reversed #225 on 2026-12-01**, so JA4L and
  JA4LS write three parts, and part c is the one-way latency of the application handshake at
  point F (#825). Point C is the first pure ACK of a connection, and JA4L reads every QUIC
  packet of a datagram, which reverses #613 (#826). The JA4SSH differences of the dissector
  are declines that cite the Zeek package, so no JA4SSH value moved (#827). **Fingerprint
  values moved:** JA4H_r and JA4H_ro on every request with no cookie, and every JA4L and
  JA4LS value on a TCP connection. `ssh-r.pcap` stream 0 now writes `JA4L-C=94_128_5421`.
  The register holds 346 keys where it held 608. The conformance suite reports 1877 passed,
  279 skipped and 608 xfailed before this round, and 2121 passed, 297 skipped and 346 xfailed
  after it.

- **The conformance suite reads the FoxIO Wireshark dissector at the pin `aaf2113`** (#814,
  #824, #829). Round
  273. **The maintainer ruled on 2026-11-30 that the FoxIO specification text decides first,
  the Wireshark dissector second and the Zeek package third**, because FoxIO commit
  `a9fcfd21` deleted the Python and Rust implementations. The dissector expected files state
  one value for each frame, so `tests/wireshark_reference.py` maps each frame to its stream.
  The dissector files hold no JA4 value, so the Zeek baselines decide JA4, and the frozen
  value of the pin `16b96d95` stays as a record where no baseline holds one. **The maintainer
  ruled five questions on 2026-12-01.** JA4H reads HTTP over TCP alone (#824). JA4T reads the
  first SYN of a connection (#829). #214 and #622 stand and cite the Zeek package. Where the
  dissector and the Zeek package disagree and the Zeek package agrees with `ja4plus`,
  `ja4plus` keeps its value and the register records a decline. **No file under `ja4plus/`
  changed and no fingerprint value moved.** The register holds 608 keys where it held 155.
  #823, #825, #826, #827 and #828 own 294 entries that a later repair moves, and #830 reads
  six rulings the audit did not measure. The conformance suite reports 1684 passed, 145
  skipped and 155 xfailed before this round, and 1877 passed, 279 skipped and 608 xfailed
  after it.

- **JA4, JA4S, JA4H and JA4L follow the FoxIO changes between `16b96d95` and `aaf21130`**
  (#811, #812, #813). Round
  272. **The maintainer ruled on 2026-11-30 that JA4 and JA4S write the hex form of the
  FoxIO specification text, and the ruling reverses #789.** FoxIO commit `a9fcfd21` deleted
  the Python and Rust implementations that #789 followed, and FoxIO commit `aaf21130` applies
  `technical_details/JA4.md:95-101` in the Wireshark dissector. Where an end byte of the first
  ALPN value is not ASCII alphanumeric, the value is the high hex digit of the first byte and
  the low hex digit of the last byte, so `ab` writes `ab` and `ba ad` of
  `tls-non-ascii-alpn.pcapng` writes `bd` (#811). The JA4H language code follows
  `decode_http_lang` of FoxIO commit `58ea0c18`: it skips whitespace and `-`, and it writes a
  character that is not a letter as two hex digits, so `  en - US` writes `enus` and `*`
  writes `2a00` (#812). JA4L reads the TTL from the innermost IP layer, as FoxIO commit
  `b59250b8` moved the Zeek reference, so `geneve.pcap` writes `125000_60` where it wrote
  `125000_200` (#813). **Each member reads a FoxIO capture of `aaf21130` from
  `tests/data/foxio_aaf21130/`**, because the vector set stays at the pin `16b96d95` until
  #814 moves it. The register holds 155 keys where it held 141: 12 under #811 and 2 under
  #813, each against the FoxIO Python output of the old pin. The conformance suite reports
  1698 passed, 145 skipped and 141 xfailed before this round, and 1684 passed, 145 skipped and
  155 xfailed after it.

- **JA4 and JA4S write `9` for each ALPN end byte of `0x80` or higher** (#789).
  Round
  270. **The maintainer ruled on 2026-10-01 UTC, and the ruling binds both repositories.**
  Crank-Git/ja4plus-go#801 holds the Go half, and the Go library ships it in `v1.3.0`. The
  ruling follows `python/ja4.py:156-157` and `rust/ja4/src/tls.rs:635-647` at `16b96d95`.
  Each end byte of `0x80` or higher now writes `9`, one per end, so `68 ff` writes `h9` and
  `ff 68` writes `9h`, where both wrote `99`. A one-byte printable value now writes the byte
  twice, so `2d` writes `--` where it wrote `99`. A control byte below `0x20`, or the byte
  `0x7F`, at either end still writes `99`, as #162 states. The vector
  `tls-non-ascii-alpn.pcapng` holds `ba ad`, and it still writes `99`. **The ruling reverses
  #127, #141 and #162 for those inputs.** `tests/test_alpn_end_byte_ruling.py` builds a
  ClientHello and a ServerHello for each of 14 inputs. **A replay of the 41 committed
  captures writes 826 values before the change and 826 after, and 2 differ.** Both sit on
  `alpn-condition.pcap`, which this project built: stream 2 writes `h9` and stream 3 writes
  `9h`, which are the FoxIO Rust values. No value of a FoxIO capture moves. The register
  moves the four entries of stream 2 from #162 to #789 and adds four entries for stream 3, so
  it holds 141 keys where it held 137. The conformance suite reports 1702 passed, 145 skipped
  and 137 xfailed before this round, and 1698 passed, 145 skipped and 141 xfailed after it.

- **`ja4plus scan` adds JA4TScan, the FoxIO active TCP server fingerprint** (#775, #776).
  Round
  269. **The maintainer reversed the decline of 2026-08-08 on 2026-09-30.** The scanner sends
  one SYN to each IPv4 target and reads the SYN-ACK and its retransmissions. Parts a to d
  use the JA4TS form of this project, so a scan value and the passive JA4TS value of one
  SYN-ACK hold the same four parts. A target whose first answer carries RST writes
  `0_rst-ack`. **The library changes no firewall state.** The command prints the four
  `iptables` rules of the FoxIO wrapper, or four pf rules on macOS, and it warns when a
  SYN-ACK arrives with no retransmission. The scanner lives in `ja4plus/scan/` behind the
  `scan` extra, and no passive module imports it. `docs/specs/foxio/JA4TScan.md` transcribes
  `FoxIO-LLC/ja4tscan` at `d01bfec4`, and `docs/specs/features/12-active-scan.md` states 35
  acceptance criteria. The divergence register records the three places where the FoxIO
  module writes another form. **The project now implements all twelve FoxIO methods.**

- **JA4 reads a ClientHello that spans TCP segments, and the FoxIO pin moves to `16b96d95`** (#772, #773, #774).
  Round
  268. **A post-quantum key share makes a browser ClientHello longer than one TCP segment**,
  and the JA4 fingerprinter read each segment alone, so it wrote no value for such a hello.
  `sigalg-grease.pcapng` of FoxIO release v1.0.1 holds a 2034-byte hello in two segments.
  The fingerprinter now holds the client payload of a connection in a bounded table until
  the hello is complete, and a gap stops the read at the first byte that has not arrived
  (#772). **JA4 removes GREASE values from the signature algorithms** at both call sites, as
  FoxIO `d66336ef` does, and the value of that capture now equals the FoxIO value in all
  four forms (#773). **A repeated MSS option or window scale option keeps its last value**,
  which the FoxIO Rust, Wireshark and Zeek sources each do at `16b96d95` (#774). The FoxIO
  pin moves from `27f0cbf9` to `16b96d95`. The seven Zeek baselines stay at `27f0cbf9`
  under `ZEEK_COMMIT`, because FoxIO `4e91886c` removed `zeek/tests/Traces`. **A replay of
  77 captures writes one new value, the JA4 of `sigalg-grease.pcapng` frame 5, and every
  other value is byte-identical.** The conformance suite reports 1684 passed, 142 skipped
  and 138 xfailed before this round, and 1702 passed, 145 skipped and 137 xfailed after it.

- **The QUIC CRYPTO reader stops at the first byte that has not arrived** (#762).
  Round
  267. **An outside reporter measured the defect on Windows against a live capture.**
  `reassemble_crypto_fragments` allocated a buffer to the highest fragment end, and each gap
  read as zero bytes. **A ClientHello whose tail arrived before its middle passed the length
  check**, and the TLS reader parsed the zero bytes as extension type 0. The reader now
  returns the bytes from offset 0 to the first gap, which its docstring already stated. The
  change reaches the ClientHello path, the ServerHello check and the JA4S reader.
  `tests/test_quic_crypto_gap.py` replays the fragment layout of the report against the
  ClientHello of `quic-with-several-tls-frames.pcapng`. **Before the repair the first
  datagram wrote `q12d032700_55b375c5d22e_c65986f5733c`**, and after it the first datagram
  writes nothing and the second writes the FoxIO value. **A replay of all 38 committed
  captures writes 788 values at version 1.2.1 and 788 here, byte-identical.** The dependency
  reader cases of `tests/test_documentation_site.py` now compare distribution names (#768),
  so a pin bump fails no case there. Three pins of the `dev` and `docs` extras move: `build`
  1.6.1, `ruff` 0.16.9 and `mkdocstrings-python` 2.0.9 (#764, #766, #767). **The conformance
  suite reports 1684 passed, 142 skipped and 138 xfailed before this round and after it.**

- **Every live prose of the repository takes the US spelling** (#663).
  Round
  266. **The maintainer ruled on 2026-08-16, and rule 17 of `.claude/rules/ste.md` records
  the ruling.** **The prose of this repository is largely agent-written**, so a worker that
  matched the surrounding spelling strengthened a convention no person chose, and each
  round made the next round more certain of it. **The sweep found 282 matches across 48
  files and it moved 109 words across 55 files**: 59 of `docs/`, 38 of `tests/`, 8 of
  `.claude/rules/`, 2 of `ja4plus/`, one of `CLAUDE.md` and one of `README.md`. **A record
  moved nowhere.** `CHANGELOG.md` holds 33 matches and the change set holds no line of it.
  The `## Changelog` table of `docs/specs/spec.md` opens at line 693 and holds 45 matching
  lines, and every hunk of that file stands between line 96 and line 632. **A quotation
  moved nowhere either**, and `.claude/rules/conformance.md:246` holds the one Markdown
  quotation that carries a British spelling. **No identifier moved and no name a caller
  reads moved.** `## Behaviour rules` stays, because `tests/test_documentation_behaviour_rule.py:118`
  reads that heading by string, and every citation of it stays with it. The seven
  `NEIGHBOUR` constants stay, `_unlabelled` stays, and `cancelled` stays where it names a
  run conclusion of the provider. **26 occurrences of `acknowledgement` stay**, because
  American English holds that form beside `acknowledgment`. **`tests/test_us_english_spelling.py`
  reads every exemption from the rule file** rather than from a list it keeps itself, so a
  new record needs no edit of the case. **The conformance suite reports 1684 passed, 142
  skipped and 138 xfailed before this round and after it.**

- **Four guards, and two of them guarded less than a reader believed** (#738).
  Round
  265. **Batch #738 holds #736, #720, #697 and #742, and no member of it moves a
  fingerprint value.** A replay of all 38 committed captures writes 788 values before the
  batch and 788 after it, and the two dumps are byte-identical. **#736 measured that the
  conformance suite discriminates no emission frame move.** #606 restored the point `B`
  emission under a mutation and the suite reported 1676 passed, 142 skipped and 138
  xfailed, which is byte-identical to the unmutated reading. **Only one of the four FoxIO
  reference sources states the frame that carries a value.** The FoxIO Wireshark dissector
  states `frame.number` on all 724 values of 26 files. The FoxIO Python expected output
  holds 1203 values under 32 distinct keys and no frame key, the FoxIO Rust snapshots hold
  460 method-keyed values and no frame key, and no `#fields` line of the seven Zeek
  baselines names a frame. **The suite therefore reads a source that frames nothing**, and
  `.claude/rules/conformance.md` records what a green conformance run does not measure.
  **#720 states that a report an agent did not return is reported as absent.** A census of
  1842 records read 1101 issue comments, 741 bodies and 0 pull-request review comments, and
  **one record of the 1842 carries the shape**. That record is the one #720 was filed for.
  **No case of this repository refuses the shape**, because the record a case would need is
  the session transcript and git tracks no copy of it, so `.claude/rules/agent-reports.md`
  states that rather than ships a guard that guards nothing. **#697 gives `get_stream` the
  byte-cap truncation the port already holds**, under parity rule 2. **The truncation
  removes no byte today**, because `add_segment` refuses the segment that would cross the
  cap. **#742 repairs a user-visible output the conformance suite cannot read.**
  `Processor.close_open_windows` dropped the four endpoint fields of every value it
  published, so the command printed `unknown` in place of the address pair. **28 values of
  the corpus reach that path and 22 of them printed `unknown`.** The 22 are JA4L, which the
  #606 row counts, and the 6 JA4SSH values already printed a pair because the key parse read
  their form. **A reader who takes the 22 of that row as a total under-counts by 6.** **The
  loss sat downstream of every guard**, because each one read a fingerprint entry and the
  entry always carried the correct pair.

- **Five rows of the divergence register record the last of the ruled questions** (#731).
  Round
  264. **Batch #731 holds #714, #622, #625, #621 and #593, and no member of it moves
  a fingerprint value.** The conformance suite reports 1676 passed, 142 skipped and 138
  xfailed before the batch and after it, against the 138 keys of
  `tests/foxio_deviations.json`. **#714 cites the JA4 transcription in the empty-list
  sentinel row**, and it repaired the two sentences that the change of #691 falsified.
  **#622 records the JA4L timing fork as permanent.** FoxIO publishes four readings that
  split two against two, so rule 1 names no value and the maintainer ruled. This project
  matches the FoxIO Python reading and the FoxIO Zeek reading, and `ja4plus-go` matches
  the Wireshark reading and the FoxIO Rust reading. **#625 records that point `B` stays
  the Initial packet that completes the ServerHello**, and the ruling of 2026-08-16
  supersedes the reason of the 2026-08-15 ruling and keeps the outcome. That earlier
  ruling read the FoxIO Rust reference and the FoxIO Zeek reference as silent, and a read
  at the pinned commit `27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8` measured that sentence
  false. **The four references state four mechanisms, which is a plurality and no
  majority, and no plurality carries a fingerprint move.** **#621 keeps the decryption
  non-goal of #129 and it replaces the reversal condition.** The condition of 2026-08-15
  fired on 2026-08-16 in form and not in substance: the port closes 72 keys of its own
  register against a weighing of about 90, `Crank-Git/ja4plus-go#164` shipped no line of
  code, and no release of the port carries the capability. **The new condition holds two
  parts.** The port cuts a release that carries the capability, and this project
  re-measures the yield against its own corpus of 138 keys and 38 captures. **#593
  declines the eight key-material names of the port** under the same reversal condition,
  because an interface that carries key material has no consumer while the capability
  stays declined. **The `gopacket` premise of #593 was stale and the row records the
  correction.** The port pins `github.com/gopacket/gopacket v1.7.1`, which reads block
  type 10 at `pcapgo/pcapng.go:43`, and the `v1.1.19` reading covers
  `github.com/google/gopacket` alone. **`scapy` reads a Decryption Secrets Block at
  `scapy/utils.py:1645`, so this project carries no reader gap and the decline rests on
  the capability alone.** **The sub-merge of `dev` into this batch repaired six
  citations that #606 moved, across two rows.** `_quic_server_initial` no longer emits the
  QUIC `JA4L-S` value. The #625 row moved to `ja4plus/fingerprinters/ja4l.py:580-623`,
  `:614-615`, `:618` and `:620-622`, and it names the new emission site at
  `ja4plus/fingerprinters/ja4l.py:689`. The #622 row moved to
  `ja4plus/fingerprinters/ja4l.py:580-623` and `:621`. **The batch review of this pull
  request measured that count**, because the record first stated three and read the three
  citations of `tests/test_ja4l_quic_point_b_ruling.py` rather than the repair.
  **This batch is the first that records one round for a whole batch**, under the model
  #727 built, and no member of it wrote a `CHANGELOG.md` entry or a `## Changelog` row.

- **The QUIC `JA4L-S` value emits from the packet that fills point `D`** (#606).
  Round
  263. **The FoxIO Wireshark dissector writes `ja4.ja4ls` and `ja4.ja4l` inside the one
  branch that fills `timestamp_D`, and this project wrote the server value on the packet
  that fills point `B`.** `wireshark/source/packet-ja4.c:1432-1451` holds that branch at
  the pinned commit `27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8`, `packet-ja4.c:1443` writes
  `hf_ja4ls`, and `packet-ja4.c:1449` writes `hf_ja4l` after it. **A reader who compares
  one frame of `tshark` against one frame of `ja4plus` therefore read the same value on
  two frames.** **The maintainer ruled #606 on 2026-08-16, and the ruling has two halves.**
  **The frame moves**, because one reference names a frame at all and it names that one.
  **The value still publishes where a connection never fills point `D`**, because the four
  references split two against two on that question and no majority exists. **The round
  therefore adopts the uncontested half and declines the contested half.**
  **`_quic_server_initial` now records point `B` and holds the value under
  `pending_server_value`**, and `_quic_ja4l` returns it beside the client value on the
  packet that fills point `D`. The server value comes first, which is the order the
  dissector writes. **`JA4LFingerprinter.close_open_windows` publishes every value point
  `D` never released**, and the caller already runs that method when the packet source
  ends. **`JA4LFingerprinter.process_packet` returns one value and it holds the second in
  `last_extra_fingerprints`**, and `ja4plus/processor.py` reports one `FingerprintResult`
  for each of them, so the command prints both values of that frame. **A replay of the 38
  committed captures moved 29 values and it removed none.** Each of the 38 captures holds
  the same value count before and after, and every value carries the same text. **7 values
  moved to the frame the dissector names**: frame 49 to 52 on
  `chrome-cloudflare-quic-with-secrets.pcapng`, 1140 to 1147 on `ssh2.pcapng`, and 144 to
  147, 149 to 153, 155 to 162, 159 to 167 and 303 to 312 on `tls3.pcapng`. **22 values
  moved to the end of the capture**, because their connections never fill point `D`. 20 of
  them sit on `tls-handshake.pcapng`, and the other two sit on `ssh2.pcapng` stream 33 and
  `tls3.pcapng` stream 25, where the server datagram coalesces an Initial packet and a
  Handshake packet. **34 of the 38 captures replayed byte-identical, and no value of any
  other method moved.** **The conformance suite reports 1676 passed, 142 skipped and 138
  xfailed before the change and after it**, and `tests/foxio_deviations.json` holds 138
  keys against 138 xfailed cases. **The divergence register gains one row.** It names all
  four readings, it states that no majority exists, and it states that the decline is
  permanent rather than provisional. `wireshark/source/packet-ja4.c:1432` and
  `rust/ja4/src/time/udp.rs:185-241` each require point `D`, and `python/ja4.py:154-157`
  and `zeek/ja4l/main.zeek:222-233` each publish the value on point `B`. **This project
  follows the Python and Zeek reading on whether the value exists, and the Wireshark
  reading on which frame carries it.** **`Crank-Git/ja4plus-go` adopted the reading that
  requires point `D` under its issue #447, so the two libraries now disagree on this
  question**, and this repository edits no file of that port. **The row states nothing
  about which packet fills point `B`**, which is the open question of #625.
  `tests/test_ja4l_quic_point_d_emission.py` holds both halves of the ruling, and a return
  of the server value from `_quic_server_initial` fails a case there.

- **The filing rule of the port lands here, and a round is a batch** (#727).
  Round
  262. **`Crank-Git/ja4plus-go/CLAUDE.md` has held the five-case filing rule since
  2026-08-13, and this repository never adopted it.** Parity rule 2 governs, because FoxIO
  specifies no filing policy, so this round copies the rule verbatim into `CLAUDE.md` under
  the new section `## How to file an issue`. **The copied rule names #410, #419, #436,
  #398, #355 and #70, and every one of them is an issue of the port.** A warning stands
  above the copy and states that, so no reader of this repository takes those numbers for
  its own. The round adds the valve the user set on 2026-08-15, which `.issue-flow.json`
  records under `filingRule`: no issue is filed whose only symptom is a stale citation, or
  a record that describes a past state. **#708, #709 and #719 are the three issues the user
  declined under that valve.**
  **A round is a batch, and it is no longer an issue.**
  `tests/test_round_entry_existence.py` failed every change set that edited a tracked file
  and recorded no round, so every member wrote `CHANGELOG.md` and `docs/specs/spec.md`. A
  read of 2026-08-15 covered the last 300 commits of `master`: 192 touch
  `docs/specs/spec.md` and 186 touch `CHANGELOG.md`, against 56 that touch a file under
  `ja4plus/`. **The mandate now reads the branch the change set belongs to.**
  `records_a_round` passes a branch whose name opens with `batch/` or `epic/`, and it
  refuses no round it finds on any other branch. The two prefixes match the two patterns of
  the base-branch filter of `.github/workflows/test.yml`, so one model names an integration
  branch in both places.
  **A run of a pull request checks out a detached merge commit**, so
  `git rev-parse --abbrev-ref HEAD` answers the literal `HEAD` and names no branch. The new
  step `Name the branch the change set belongs to` writes `ROUND_ENTRY_BRANCH` from
  `github.head_ref` and `github.ref_name`, which names the head branch on every event the
  workflow accepts. Verified against
  https://docs.github.com/en/actions/reference/workflows-and-actions/contexts (retrieved
  2026-08-15). **That step runs no `git fetch`**, so the one-command rule #586 measured
  stands untouched and
  `test_a_fetch_step_of_the_test_job_runs_one_git_fetch_command` reads the same four steps.
  **The 261 rounds already recorded stay byte for byte**, and the new model begins at round
  262, which is this entry. **The dense sequence stays**, because
  `test_the_changelog_assigns_every_round_from_one_to_the_row_count` caught the duplicate
  rounds of #482 and it is cheap under the new model. **The two recorded commits stay and
  the workflow keeps fetching both.** `test_the_reading_fails_the_change_set_of_the_defect`
  and `test_the_reading_passes_the_change_set_that_records_a_round` now read each commit
  under a batch branch, and a new case reads the defect commit under a member branch and
  passes it. **The reading changed and the evidence did not.**
  **The routine `TBD` sweep goes out and one guard keeps the form.**
  `tests/test_breaking_change_record.py` requires that both records name the Python floor
  the package states, and #575 met that reader on the branch that moved the floor. A member
  that trips that guard still writes an unassigned round entry and the matching row, so
  this round deleted no case of that module and changed no pattern of it.
  `.claude/rules/batch-gate.md` records the reading under
  `### One guard still takes a record from a member`.
  **Three prose records stated the older model and this round repairs each one**, under the
  valve above. The paragraph of `.claude/rules/batch-gate.md` that named the member pull
  request as the change set the check exists to refuse now quotes that wording and states
  that #727 superseded the example. The module docstring of
  `tests/test_changelog_round_agreement.py` and the module docstring of
  `tests/test_breaking_change_record.py` each carried the sentence that every member writes
  `TBD`, and each one now states the new model and quotes the older wording. **This round
  changes no file under `ja4plus/` and it moves no fingerprint.** The conformance suite
  reports 1676 passed, 142 skipped and 138 xfailed on the base commit and the same three
  counts after the change, and `tests/foxio_deviations.json` holds 138 keys against those
  138 xfailed cases. **Eighteen cases of `tests/test_round_entry_existence.py` failed
  before the reading changed**, and
  `test_a_member_change_set_that_records_no_round_passes` was one of them.
  **The self-review found sixteen defects and this round repairs every one.** The writing
  lens read thirteen sentences past the limit of rule 1 of `.claude/rules/ste.md`, two
  passive sentences that rule 11 bars, and the verb `parts` where `separates` reads
  plainly. **The correctness lens walked the six events the workflow accepts and it found
  no state where the reading passes a batch change set that records no round.**
  **The `## Terms` table barred the word this round writes twenty times.** The
  `delegation` row names `mandate` under `Do not use`, so `mandate` had one barred meaning
  and no meaning of its own. `.claude/rules/ste.md` states that a writer who needs a word
  the table does not hold adds it, so this round adds a `mandate` row. That row states the
  one meaning the word carries, and it names the `delegation` row that bars the other. The
  unit suite caught one more defect, in
  `tests/test_documentation_version_claims.py::test_the_reader_cuts_every_changelog_entry`.
  **That case cuts every entry below the first third-level heading, and it then bars the
  opener of a round sentence**, and the entries of `## [Unreleased]` stand above that
  heading. Each one therefore wraps that sentence, so the opener ends one line and the
  number opens the next. This entry named an unassigned round inside its prose, which wrote
  the barred opener on one line, and the repair names that round in words instead. The unit suite
  reports 5856 passed, 8 skipped and 8 xfailed, and coverage holds at 94% with 4489
  statements and 271 misses. `ruff check`, `ruff format --check` and
  `mypy --strict ja4plus/` each report no issue.

- **The divergence register states the JA4 ALPN condition as the printable ASCII range**
  (#601).
  Round
  261. **Two rows of the divergence register stated the condition as `not alphanumeric`,
  and `ja4plus/fingerprinters/ja4.py:99` tests the printable ASCII range `0x20-0x7E`.** A
  reader who implemented a row implemented the wrong condition. **The Go port read these
  rows**, and it carried the wording into the requirements FR-parity-8 and FR-parity-9 of
  `Crank-Git/ja4plus-go`. The record of round 33 states the correction, dated 2026-08-07,
  and that round corrected the code and `docs/implementation_notes.md` alone. **The row that #127 wrote now names a
  byte outside `0x20-0x7E`**, and it keeps the value `99` and every ruling it carried.
  **The ruling row of #522 now states the condition on the first byte and on the last
  byte**, and it keeps the value `hh`, the ruling of 2026-08-10 and the citation of #522.
  **A one-byte value reads the alphanumeric test and not the printable range**, and
  `ja4plus/fingerprinters/ja4.py:85-89` holds that branch. It writes `hh` for a one-byte
  value that is alphanumeric, and `99` for every other one-byte value. **The self-review
  found that a restatement of the printable range alone loses that input class.** A first
  ALPN value of one space falls inside `0x20-0x7E` and it is not alphanumeric, so a row
  that states the range alone describes no output for it while the code writes `99`. The
  ruling row therefore states three sentences: `hh` for one alphanumeric byte, `99` for
  every other one-byte value, and `99` for a longer value whose first byte or last byte
  falls outside the range. **A third row states the same one-byte rule, and this round
  repairs it too.** `JA4 ALPN value for a first ALPN value of one byte` read
  ``Repeats the byte and writes `hh`.``, which the repaired ruling row then contradicted.
  **The change falsified it, so the same pull request repairs it**, under the filing rule
  the user set on 2026-08-15. **This round changes no file under `ja4plus/` and it moves no
  fingerprint.**
  The conformance suite reports 1676 passed, 142 skipped and 138 xfailed on the base commit
  `9e8aed4`, and it reports the same three counts after the change.
  `tests/foxio_deviations.json` holds 138 keys against those 138 xfailed cases. **Three new
  cases of `tests/test_alpn_ruling_register.py` failed before the rows changed**, and the
  first one reported ``AssertionError: the divergence register holds no row named 'JA4 ALPN
  value for a byte outside `0x20-0x7E`'``. **Two cases read the three rows that state the
  condition of a value of two bytes or more**, and the position rule that #162 wrote
  already stated the range, so that row needed no change. **The third case reads the two
  rows that state the one-byte rule.** **The module docstring of that file restated the
  loose condition**, and this round repairs it, because the change falsifies it. The unit
  suite
  reports 5839 passed, 8 skipped and 8 xfailed, and coverage holds at 94% with 4489
  statements and 271 misses. `ruff check`, `ruff format --check` and `mypy --strict
  ja4plus/` each report no issue.

- **The project manager files no issue for a stale citation or a spent record** (#704).
  Round
  258. **A read of 2026-08-15 measured the last 300 commits of `master`: 56 touch a file
  under `ja4plus/`, 192 touch `docs/specs/spec.md` and 186 touch `CHANGELOG.md`, against
  333 closed issues.** The bookkeeping had become the deliverable, and a guard that
  tightens finds more of what it now refuses, so the backlog regenerated itself. #708 and
  #714 exist because a batch-ownership rule forbade a worker from repairing a file it had
  just falsified. **The user set the rule on 2026-08-15 and `.issue-flow.json` records
  it**: a worker repairs what its own change falsifies in the same pull request, a finding
  that does not fit becomes a comment on an issue that exists, and a defect of the library
  is still filed. #709, #708 and #719 are declined under it.

- **The conformance rules now state what a delegated session may rule** (#597).
  Round
  260. **`.claude/rules/conformance.md` reserved every ruling to the user, and the
  `## Terms` table of `docs/specs/spec.md` stated the same.** A delegated session met that
  question with no guidance, so it had to stop or improvise. The new section
  `## What a delegated session may rule` holds both delegations the user made. **The narrow
  delegation of 2026-08-12 permits a ruling on a schema violation alone**, under the five
  conditions of `Crank-Git/ja4plus-go#246`, and condition 2 bars a reference split.
  **The recording delegation of 2026-08-15 permits a ruling that keeps the present
  behaviour and writes one row of the divergence register.** Four ruling comments state
  that second delegation in the same words, on #595, #607, #608 and #613, and the section
  quotes them rather than rewrites them. **The two delegations reach different questions and
  the section states how they relate.** #595 and #613 each rule a question the FoxIO
  implementations split on, and each ruling of 2026-08-15 left every line of the
  fingerprinter as it stood, so a section that stated the narrow delegation alone would
  have contradicted four merged rulings. **A reference split is never delegable as a
  schema violation**, and that sentence carries a case. The `## Terms` table gains the
  four rows `delegation`, `delegated ruling`, `schema violation` and `reference split`,
  and the `ruling` row now names the delegated case. New file
  `tests/test_delegated_ruling_rule.py` holds 18 cases, and 15 of them failed before the
  section existed. **The other three drive the three readers of the file in both
  directions**, so a reader that reports nothing fails a case rather than passing every
  other one. **The section reader of `tests/test_ported_pattern_cost.py` reads a line that
  opens with an issue number as a heading**, and it then stops at that line; one paragraph
  of the first draft reached no case for that reason, and the section states the warning.
  **The self-review found two defects and this round repairs both.** The correctness lens
  read one case whose name claimed the narrow subsection and whose body read the whole
  section, and the case now names that scope. The writing lens read the noun `grant`
  rotating against `delegation` across all four files, which rule 7 of
  `.claude/rules/ste.md` bars, and every live sentence now writes `delegation`. **The
  `delegation` row of the `## Terms` table rejects `grant`**, so no later writer
  reintroduces the rotation. One comment of the test module stated that the quotation
  names the user, and the quotation names the maintainer.
  **This round changes no file under `ja4plus/` and it moves no fingerprint.** The
  conformance suite reports 1676 passed, 142 skipped and 138 xfailed, and
  `tests/foxio_deviations.json` holds 138 keys against those 138 xfailed cases.

- **The vector download filter now names the JA4H block, the JA4SSH block and the JA4X
  list item** (#684).
  Round
  259. **`tests/download_test_vectors.py:141` held `RUST_COMPARED_FIELDS` with four
  entries, and `tests/test_foxio_rust_parity.py` compares six methods.** #670 added the
  JA4H comparison and #671 added the JA4SSH comparison, and neither round moved the field
  list. **The issue body and the plan comment stated different forms, and a measurement
  decided between them.** A read of 2026-08-15 applied each candidate form to the eleven
  committed snapshots under `tests/foxio_vectors/rust_expected/`: `b"ja4h: "` matches 0
  snapshots and `b"- ja4h: "` matches 5, and `b"ja4ssh: "` matches 0 and `b"ja4ssh:"`
  matches 1. **The `http` block writes the value as a list item and the `ja4ssh` block
  names no field at all**, so the list now holds `b"- ja4h: "` and the block opener
  `b"ja4ssh:"`. **The same measurement falsified an entry the issue did not name, and this
  round repairs it.** `b"ja4x: "` matches 0 of the 11 snapshots and `b"- ja4x: "` matches
  5, because the snapshot writes `    - ja4x: <value>` inside the `tls_certs` block. That
  is the defect the JA4H entry carried, on the entry that stood in the list already, so
  the list now holds `b"- ja4x: "`. **The kept-snapshot count stands at 11 before this
  round and 11 after it**, and a read after the JA4X repair alone reports 11 as well.
  Every committed snapshot that holds a JA4H block, a JA4SSH block or a JA4X value holds a
  JA4T value or a JA4 value as well. **The filter therefore refuses no snapshot it kept
  before.** **New file `tests/test_download_filter_fields.py` holds the field list against
  the parity module**, and no case held the two files together before it. Three of its ten
  cases failed on the base commit `4d00e09`, one for each repaired form, and all ten pass
  now. **`keeps_rust_snapshot` now holds the
  condition that stood inside `download`**, so a case reads the condition the refresh runs
  rather than a copy of it. **This round changes no file under `ja4plus/` and it moves no
  fingerprint.** The conformance suite reports 1676 passed, 142 skipped and 138 xfailed on
  the base and the same three counts after the change, and `tests/foxio_deviations.json`
  holds 138 keys against those 138 xfailed cases. The unit suite reports 5745 passed, 8
  skipped and 8 xfailed beside 114 subtests, and two of those cases parametrize over the
  tracked file list and read the new module. `ruff check ja4plus/ tests/`,
  `ruff format --check ja4plus/ tests/` and `mypy --strict ja4plus/` each report no issue.
- **`docs/specs/foxio/JA4SSH.md` now states what the parity harness compares** (#683).
  Round
  253. **The page carried a section named `Why the parity harness never compared this
  value`, and #671 built that comparison in round 242.**
  `tests/test_foxio_rust_parity.py:1717` opens `TestTheJa4sshValuesTheRustSnapshotHolds`,
  which reads the `ja4ssh` block of
  `tests/foxio_vectors/rust_expected/ja4__insta@ssh2.pcapng.snap:215-217` and measures
  `ja4plus` against both values. The heading therefore claimed an absence the suite fills.
  **The section also carried a stale citation.** It named line 72 of
  `tests/test_foxio_rust_parity.py` for the `SNAPSHOT_METHODS` declaration. #216 added
  `JA4T` to that tuple and the declaration moved. Line 72 holds a comment about a capture
  today. The declaration stands at `tests/test_foxio_rust_parity.py:148`, and it names the
  five methods JA4, JA4S, JA4T, JA4L-C and JA4L-S. **The new
  section cites that line and the class line, and it repeats the stale citation nowhere.**
  **`SNAPSHOT_METHODS` names no JA4SSH field at all**, because the `ja4ssh` block writes
  each value as a bare list item, so the class reads that block with its own reader.
  `tests/citation_line_allowlist.json` recorded the stale citation under #709, and this
  round removes that entry, so the file keeps 24 of the 25 entries. **The measurement table
  of the page stays as it stands**, because a record of a past measurement records a past
  state, and the page now states the date of 2026-08-08 beside it and names the value
  `ja4plus` produces today. **`tests/test_ja4ssh_parity_record.py` asks a question
  `tests/foxio_citation_lines.py` does not.** That reader asks whether the cited lines hold
  a statement, and this one asks whether the page cites the line that holds the named
  statement, so a third move of either declaration fails a case here. **No file under
  `ja4plus/` changed, so no fingerprint moved and no output field moved.** The conformance
  suite reports 1676 passed, 142 skipped and 138 xfailed before and after, against the 138
  keys of `tests/foxio_deviations.json`. **The red-to-green is the five new cases**, and
  all five fail on the page as it stood.
- **`docs/specs/foxio/JA4.md` now transcribes the JA4 image and the JA4 text
  specification** (#691). Round
  252. **JA4 is the one method of the twelve that carries a
  complete text specification beside its image**, and the transcription directory held a
  page for every other method. A reader who searched it for a JA4 rule found silence.
  **The page reads two files**, `technical_details/JA4.png` and
  `technical_details/JA4.md`, and it states which one carries each rule. Both hashes
  reproduce the inventory of `docs/specs/foxio/README.md` exactly: the text file reads
  9153 bytes and `14a9623ad05d6f8b5ccbff2023dc6fce10ff012dc2d202b497e3bc029aa75c94`, and
  the image reads 61637 bytes and
  `1bd63c14b3b96c2b70bfa8e85632450c9396af9a13e274489c0cb02f2a7e9615`. **A read of the
  provider on 2026-08-15 answers the second question of #691**, and it lists
  `technical_details/` at the pinned commit: twelve files, nine images and three text
  files. `JA4H.md` is 278 bytes and it builds no fingerprint, so **no method beside JA4
  holds a live text specification and this round files no further issue.** **The image
  draws a value that its own caption does not describe.** It captions `JA4_b` as the
  sorted cipher hash and it draws `acb858a92679`, which is the hash of the unsorted list,
  and `technical_details/JA4.md:219` names that same value as the part b of the
  original-order form. The sorted list hashes to `8daaf6152771`. **No tool writes the
  string the image draws**, and `t13d1516h2_acb858a92679_e5627efa2ab1` appears in no file
  of `tests/` and in no file of `docs/`. **The text file states two example values and
  they disagree**: `technical_details/JA4.md:36` reads `b186095e22b6` for part c and
  `technical_details/JA4.md:194` reads `e5627efa2ab1`. The second is the value the stated
  rule produces, and this round reproduced it from the input the file prints at
  `technical_details/JA4.md:154`. `b186095e22b6` appears in no file of this repository.
  **The Wireshark dissector writes no JA4 value at all.**
  `wireshark/source/packet-ja4.c:1723-1741` registers fifteen header fields, none reads
  `ja4.ja4`, and the dissector builds a client string nowhere. **Three references
  therefore corroborate each rule**, and the page names the Python implementation, the
  Rust implementation and the Zeek package. **The worked example reproduces in this
  project byte for byte.** `tests/foxio_vectors/tls-sni.pcapng` holds the one stream whose
  wire order matches, and `ja4plus` writes the `JA4`, `JA4_o`, `JA4_r` and `JA4_ro` values
  that `technical_details/JA4.md:194`, `:219`, `:205` and `:213` state. **A client that
  randomizes its extension order writes one `JA4` value and many `JA4_o` values**, which
  is the reason JA4 sorts. **The page holds 16 rules and 3 disagreements**, and it changes
  no fingerprinter. Two rules stay uncertain and keep the vector fallback: the `d`
  protocol character, which the text states and no implementation writes, and the hex form
  of an ALPN byte that is not ASCII alphanumeric, which
  `technical_details/JA4.md:95-104` states and no implementation writes either. **167 JA4
  values of the FoxIO Python expected-output files all open with `t`**, and the 191 values
  of `tests/foxio_vectors/rust_expected/` open with `t` 140 times and with `q` 51 times,
  so no vector measures the `d` character. **39 register entries name the JA4 family**,
  23 under #138 and 16 under #162, and this round changes none of them. **The page
  falsifies one live sentence of the divergence register**, which reads that
  `docs/specs/foxio/` holds no `JA4.md` transcription. Batch #704 owns that table, so this
  round edits no row of it and #691 records the constraint on that batch. **The Changelog
  row of round 248 states the same sentence and it stays as written**, because a Changelog
  row records a past measurement. New file `tests/test_foxio_ja4_transcription.py` holds
  the page against the inventory, the register and the vector set, and nine of its twelve
  cases failed before the page existed. **This round changes no file under `ja4plus/` and
  it moves no fingerprint.** The conformance suite reports 1676 passed, 142 skipped and
  138 xfailed on the base and the same three counts after the change, and
  `tests/foxio_deviations.json` holds 138 keys against those 138 xfailed cases.
- **The citation guard now reads `docs/implementation_notes.md`, and it refuses a citation
  whose lines hold no statement** (#690). Round
  251. **A read of 2026-08-15 measures 19 repository-owned citations of that page, 0 past
  the end of their file and 5 that name a blank line or a comment line.** That measurement
  reproduces the one #690 records, at the tip of `batch/705-citation-records-a` rather than
  at `dda5ae7`. **#668 globbed `docs/specs/foxio/` alone, so this page drifted while the
  ten transcription pages stayed clean.** `tests/foxio_citation_lines.py` holds the new
  name `OUTSIDE_PAGES`, and `pages()` returns the ten pages and this one. **The condition
  of #668 read the line count alone, so a citation of a blank line passed it.** A blank
  line names nothing, and a line that holds a comment alone names nothing either. The new
  function `names_a_statement` reads the cited lines and it returns False where every one
  of them is blank or opens with `#`. **A docstring line and a closing bracket each belong
  to a statement, so both pass.** **Six citations of `docs/implementation_notes.md` moved.**
  `ja4.py:193` named `# Form part_a of the fingerprint` and it now names `ja4.py:226`, which
  holds `if sorted_ext_str:`, the guard the prose describes. `ja4ts.py:68` named a blank
  line and it now names `ja4ts.py:332`, which states that the option list keeps the
  original order.
  `ja4d.py:212` named `# Get raw UDP payload` and it now names `ja4d.py:214`, which calls
  `_parse_dhcp_options`. `ja4d6.py:277` named a blank line and it now names `ja4d6.py:287`,
  which calls `_parse_dhcpv6_payload`. `ja4ssh.py:221-222` named a comment about the
  message tracker where the prose states that `ja4plus` closes the last window on a FIN+ACK
  packet, and it now names `ja4ssh.py:268`, which holds that test. **The sixth citation
  stands outside the class this guard refuses, and the page named no statement it
  describes.** `ja4t.py:67` closed the docstring of `process_packet`, which states what a
  repeated SYN produces, and the prose states that the option list keeps the wire order;
  the citation now names `ja4t.py:192`, which states that rule. **The widened condition
  fails 27 citations of `docs/specs/foxio/` that #668 measured and passed.** 12 name a
  blank line and 15 name a comment alone, and 8 of the 12 stand under a pin. New file
  `tests/citation_line_allowlist.json` records all 27, as 25 entries keyed on the page and
  the written citation, and every entry names #709. **A citation of a comment line is not
  always wrong**, because a page may cite the comment that states a reason;
  `tests/test_foxio_rust_parity.py:72` is such a line and six pages cite it. **#709 reads
  each of the 25 and it removes that file.** **This round repairs no page a sibling of
  batch #705 holds.** `docs/specs/foxio/JA4SSH.md:405` carries the same wrong
  `ja4ssh.py:221-222` citation, #683 held that page in this batch, and the allowlist
  records it instead. **The reversals prove the third class in both directions.** Two cases
  read the first blank line and the first comment line of `ja4plus/fingerprinters/ja4h.py`
  at run time, because a case that writes a fixed line number goes stale on the next edit
  of that file, which is the defect class this guard reports. Seven cases failed before the
  change. **One case reads the corpus with the allowlist off**, so an entry the repair
  removes fails there rather than hiding the next defect of the same citation. **This round
  changes no file under `ja4plus/` and it moves no fingerprint.** The conformance suite
  reports 1676 passed, 142 skipped and 138 xfailed on the base and the same three counts
  after the change, and `tests/foxio_deviations.json` holds 138 keys against those 138
  xfailed cases.
- **The parity rules now state that a pattern this project takes from the port carries no
  statement of its cost** (#650). Round
  250. **Parity rule 2 of `CLAUDE.md` adopts the interface the port ships, and it adopts
  no statement of cost.** Go runs a finite automaton and it backtracks nowhere, Python
  `re` backtracks, and one pattern therefore costs two amounts. **#612 followed parity rule 2 literally and it shipped a
  backtracking defect to a branch.** Its own self-review measured `GET a` plus 32000
  spaces plus `HTTPX` at **3017.9 milliseconds** under the ported form and at **0.630
  milliseconds** under the repaired one. `is_http_request` reads 8192 bytes of every TCP
  payload, so one crafted packet bought about 200 milliseconds of processor time.
  **`.claude/rules/conformance.md` holds the new subsection `### A pattern the port ships
  carries no statement of its cost`**, under the `## Parity` heading where parity rule 2
  already stood. It requires a measurement against hostile input before a regular
  expression from the port lands, and it quotes the two readings of #612. **The `## Parity
  with ja4plus-go` section of `CLAUDE.md` names the rule file in one sentence**, so a
  reader of the parity rules reaches the rule and its cause without opening #612. **The
  subsection also records the repair this project cannot write.** Python accepts the
  atomic group `(?>...)` from release 3.11, `pyproject.toml:24` reads
  `requires-python = ">=3.10"`, and a repair that raises that floor is a ruling for the
  user. **This round changes no file under `ja4plus/` and it moves no fingerprint.** The
  conformance suite reports 1676 passed, 142 skipped and 138 xfailed on the base commit
  `dda5ae7` and the same three counts after the change, and
  `tests/foxio_deviations.json` holds 138 keys against those 138 xfailed cases. **New file
  `tests/test_ported_pattern_cost.py` holds ten cases, and five of them failed on that
  base commit.** The other five drive the two readers of the file in both directions, so
  a reader that reports nothing fails a case rather than passing every other one. **This
  round sweeps no regular expression the tree already holds**, and #650 records that
  boundary.
- **The divergence register records the QUIC packets of one datagram that JA4L reads**
  (#613). Round
  257. **This project reads the first packet of a UDP datagram and no other packet of
  it.** `long_header_packet_type` reads `first_byte = udp_payload[0]` at
  `ja4plus/utils/quic_utils.py:65`, and `ja4plus/fingerprinters/ja4l.py:563` calls that
  function once for each datagram. RFC 9000 Section 12.2 permits a datagram that carries
  more than one QUIC packet. **A server datagram that coalesces an Initial packet and a
  Handshake packet therefore returns at `ja4plus/fingerprinters/ja4l.py:582`, which fills
  point `B`.** It reaches `ja4plus/fingerprinters/ja4l.py:599` nowhere, which is the line
  that fills point `C`, so the client Handshake packet that follows gives no `JA4L-C`
  value. **Three FoxIO references answer this question, and they split two against one.**
  `python/ja4.py:403-404` holds `if isinstance(quic, list):` and `quic = quic[0]`.
  `rust/ja4/src/time/udp.rs:278` calls `quic.first("quic.long.packet_type")`, and
  `rust/ja4/src/pcap.rs:123` states that `first` returns the value of the first field.
  `wireshark/source/packet-ja4.c:969` walks every field of the dissection tree, and
  `wireshark/source/packet-ja4.c:1408` matches each `quic.long.packet_type` field of that
  walk. **The Zeek reading is incomplete**, because `zeek/ja4l/main.zeek:237` hooks one
  event for each QUIC Handshake packet and the QUIC analyzer of Zeek is not in the FoxIO
  corpus. **The majority reading is the one this project already holds.** **This round
  read all six FoxIO citations at the pinned commit
  `27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8`, and it moved none of them.** **It did move
  both citations of this repository.** The body of #613 names
  `ja4plus/utils/quic_utils.py:64` for the read of the first byte and the tip holds it at
  `:65`, and it names `ja4plus/fingerprinters/ja4l.py:558` for the read of the packet type
  and the tip holds it at `:563`. **The corpus separates the two readings on two
  captures.** `tests/foxio_vectors/wireshark_expected/ssh2.pcapng.json` holds no JA4L
  value on frame 1042 and `279_128_quic` on frame 1046, and
  `tests/foxio_vectors/wireshark_expected/tls3.pcapng.json` holds none on frame 295 and
  `271_128_quic` on frame 297. **The FoxIO Python file agrees with this project on the two
  connections those frames carry.** `tests/foxio_vectors/ssh2.pcapng.json` stream 33 holds
  `16192_57` under `JA4L-S` and no `JA4L-C` key, and `tests/foxio_vectors/tls3.pcapng.json`
  stream 25 holds `3583_57` under `JA4L-S` and no `JA4L-C` key. **The conformance suite of
  this project compares one stream and never one frame**, so the four per-packet
  comparisons the port declines reach no key here. `tests/foxio_deviations.json` already
  declines `ssh2.pcapng/33:51810/JA4L-S.1` and `tls3.pcapng/25:61884/JA4L-S.1` under #225,
  on the `quic` marker and never on this reading. **The port applied its half of the ruling
  with five register entries and no code change.** `testdata/deviations.json` of the port
  holds `ssh2.pcapng/1046/JA4L.1`, `ssh2.pcapng/1046/JA4LS.1`, `tls3.pcapng/297/JA4L.1`,
  `tls3.pcapng/297/JA4LS.1` and `tls3.pcapng/153/JA4L.1` under the ruling `#449`, and batch
  pull request #680 of the port merged them into `dev` at `56b9a52` on 2026-08-15. **The
  row therefore records a reference split against FoxIO and no divergence from the port.**
  **The two records name two dates for one ruling, and this round measured both.** A
  comment of `Crank-Git/ja4plus-go#449` of 2026-08-14 states
  `ruling: the maintainer ruled answer 2 on 2026-08-14`, and a second comment of
  2026-08-15 states `The maintainer ruled this on 2026-08-15 UTC`. Each of the five
  register entries of the port names 2026-08-15. New file
  `tests/test_quic_coalesced_datagram_ruling.py` holds 16 cases. Eight read the row, two
  read the two cited lines, three drive one synthetic QUIC connection, and three read the
  two vector sets. The unit suite rises from 5749 collected to 5768, which is 16 cases of
  the new file and 3 cases that parametrize over the tracked Python files. It reports 5752
  passed, 8 skipped, 8 xfailed and 114 subtests passed, against a base of 5733 passed with
  the same other counts. **Two of those three cases read `git ls-files`, so a read taken
  before the new file was staged counted 5766 and not 5768.**
  `tests/test_documented_method_count.py` counted the file at once, and
  `tests/test_ruling_vocabulary.py` and `tests/test_statistics_thread_term.py` counted it
  after the stage. **Warning: end a line of an entry with the round word, and put `TBD.` at
  the head of the next line.**
  `tests/test_documentation_version_claims.py::test_the_reader_cuts_every_changelog_entry`
  cuts this file at its first `### ` heading, so the `## [Unreleased]` section stands above
  the cut and that case reads it as prose. That case refuses the round word where a space
  follows it. **The one-line form failed the case twice in this round**, once in the entry
  itself and once in a sentence that quoted the refused text. Every other entry of this
  section already carries the wrap. The conformance suite
  reports 1676 passed, 142 skipped and 138 xfailed before this row and after it, against
  the 138 keys of `tests/foxio_deviations.json`. `ruff check ja4plus/ tests/`,
  `ruff format --check ja4plus/ tests/` and `mypy --strict ja4plus/` report no issue.
  **The cases came first, and each one can fail**: against the register with no row they
  failed 8 of 16, and each failure read
  `the divergence register holds no row named 'The QUIC packets of one datagram that JA4L reads'`.
  **One control case separates the two readings on behaviour.** A connection whose server
  Handshake packet reaches its own datagram gives `JA4L-C=5000_64_quic`, and the same four
  QUIC packets under one coalesced server datagram give no client value at all. **This
  round built no reversal of the reading, because a reversal is the code change the ruling
  declines.** `Crank-Git/ja4plus-go#449` records that a reading of every packet closes 4
  per-packet comparisons of the port and opens 2 per-stream comparisons there, and this
  round re-measured no figure of that measurement. **The self-review made four repairs.**
  `test_the_register_names_the_two_frames_that_carry_a_coalesced_datagram` read the two
  JA4L values alone, so it passed where the row named the wrong frame. It now reads each
  frame number as well, and a row that states `frame 9999` in place of `frame 1042` fails
  it. One sentence of the divergence register row ran 29 words, over the 25 that rule 1 of
  `.claude/rules/ste.md` allows, and it is now two sentences. **The exemption of that
  standard covers the `## Changelog` table and the entries of this file, and it reaches no
  row of the divergence register.** The docstring of `_server_initial` held the four-word
  noun cluster `QUIC server Initial packet`, which rule 8 refuses. `CLIENT_DCID` carried no
  reason comment, and the sibling file gives every constant one. No file under `ja4plus/`
  changed, so no fingerprint moved and no register entry moved.
- **The divergence register records the packets a JA4SSH window counts** (#608). Round
  256. **This project counts the segment that completes an SSH message, and the
  `ssh.direction` label of the `tshark` SSH dissector counts fewer frames on two
  captures.** `ja4plus/fingerprinters/ja4ssh.py:247` holds the test, and `is_ssh_packet`
  at `ja4plus/utils/ssh_utils.py:504` holds the banner read. `sshv1.pcap` and `v6.pcap`
  each count 43 frames here and 39 there, and the extra frames are 63, 65, 68 and 70.
  `ssh2-malformed.pcap` and `ssh2-moloch-crash.pcap` each count 13 frames here and 10
  there, and the extra frames are 14, 19 and 21. **The dissector labels no frame that
  this project leaves uncounted**, on all nine SSH captures of `tests/foxio_vectors/`.
  **The server count of 21 describes the reassembly state of the dissector, and it
  describes no property of the connection**, so `.claude/rules/conformance.md` declines
  it. The dissector reassembles 480 bytes across frame 63 and frame 65 of `sshv1.pcap`,
  and it reports `[2 Reassembled TCP Segments (480 bytes): #63(16), #65(464)]`. Its own
  SSHv1 framing is `4 + (8 - length % 8) + length`, and that arithmetic asks for 484
  bytes, so frame 68 and frame 70 reach no SSH dissection. Frame 68 holds 28 bytes and
  opens `00000015`, and `4 + 3 + 21 = 28`. Frame 70 holds 20 bytes and opens `00000009`,
  and `4 + 7 + 9 = 20`. **The 21 labeled server segments hold six lengths of 12 and six
  lengths of 20, and frame 70 adds a seventh length of 20**, so a consistent framing rule
  produces `s20` and never the `s12` of the plugin. **The reference is not unanimous on
  this capture**: `tests/foxio_vectors/wireshark_expected/sshv1.pcap.json` holds
  `c20s12_c18s21_c10s1` on frames 72 to 75, `tests/foxio_vectors/sshv1.pcap.json` holds
  one stream entry with `ssh_extras` and no JA4SSH value, and the corpus holds no Rust
  snapshot and no Zeek baseline for that capture. **#608 read two repairs and each one
  costs more than the gap**, because the first writes a length computation that the same
  dissector contradicts and the second states a boundary rule no FoxIO source holds.
  **The maintainer ruled on 2026-08-15 that the present selection stands**, and
  `Crank-Git/ja4plus-go#491` ruled the other half on 2026-08-14 and changed no line of
  the port. `testdata/deviations.json` of the port holds `sshv1.pcap/72/JA4SSH.1` and
  `v6.pcap/72/JA4SSH.1`, each recording `ours` as `c20s20_c18s25_c10s1`, which is the
  value this project produces. **The row therefore records a declined defect against
  FoxIO and no divergence from the port.** **This round re-measured every count of #608
  on 2026-08-15, with TShark (Wireshark) 4.6.7**, and each one reproduced. **It corrects
  one sentence of #608**, which states that this project labels no frame the dissector
  leaves unlabeled; the measured relation runs the other way. New file
  `tests/test_ja4ssh_packet_selection_ruling.py` holds 15 cases. Nine read the row, one
  reads the module, and five drive the fingerprinter over two captures and one synthetic
  connection. The unit suite rises from 5731 collected to 5749, which is 15 cases of the
  new file and 3 cases that parametrize over the tracked Python files. **The register row
  and the two round records add no case**, and #607 measured that a row of that table can
  add two. It reports 5733 passed, 8 skipped,
  8 xfailed and 114 subtests passed. The conformance suite reports 1676 passed, 142
  skipped and 138 xfailed against the 138 keys of `tests/foxio_deviations.json`, which
  are the counts #607 recorded. `ruff check ja4plus/ tests/`,
  `ruff format --check ja4plus/ tests/` and `mypy --strict ja4plus/` report no issue.
  **The cases came first, and each one can fail**: against the register with no row they
  failed 9 of 15, and each failure read
  `the divergence register holds no row named 'The packets a JA4SSH window counts'`.
  **Two reversals of the selection each fail a case, and this round measured both.** A
  selection that counts a segment which completes no SSH message fails 2 of 15,
  among them `test_a_segment_that_holds_part_of_a_message_counts_no_packet`. A selection
  that drops the banner test fails 5 of 15, among them
  `test_the_sshv1_capture_produces_the_value_of_the_present_selection`. **The self-review
  made two repairs.** The row cited `ja4ssh.go:359` for the port and named no branch, and
  the `dev` branch of the port holds that same test at `ja4ssh.go:368`, so the row now
  names the branch of each line. `test_the_register_names_the_counts_of_both_selections`
  read each count as a bare number, and `10` occurs in `c10s1` and in `#105`, so that case
  passed where the sentence it reads was gone; it now reads the whole sentence. No file
  under `ja4plus/` changed, so no fingerprint moved and no register entry moved.
- **The divergence register records the frame that emits a JA4H value** (#607). Round
  255. **This project emits at the end of the header block, and the port waits for the
  body**, so the row records a divergence from the port as well as one from FoxIO.
  `header_block_end` at `ja4plus/utils/http_utils.py:105` returns the offset past the
  header block terminator, `ja4plus/fingerprinters/ja4h.py:154` reads that offset, and
  `ja4plus/fingerprinters/ja4h.py:175` returns the value. The JA4H module names
  `Content-Length` nowhere, so a request that declares a body and carries none produces a
  value here. `HTTPMessageIsComplete` at `internal/parser/http.go:185` of the port holds
  the value until the payload after the header block reaches the count that
  `Content-Length` names, and `ja4h.go:130`, `ja4h.go:174` and `ja4h.go:387` are its three
  call sites. **The maintainer ruled the port half on 2026-08-13 under
  `Crank-Git/ja4plus-go#455`, and the ruling of 2026-08-15 on #607 keeps the present frame
  here.** **The four FoxIO implementations state two triggers, and no FoxIO source states a
  rule for an incomplete body.** `zeek/ja4h/main.zeek:186` computes the value in
  `event http_message_done(c: connection, is_orig: bool, stat: http_message_stat)`, and
  that file holds no handler for a partial request. `wireshark/source/packet-ja4.c:1634`
  gates the emission on `if (http_req != -100) {`, and `wireshark/source/packet-ja4.c:1149`
  sets that variable from the field `http.request.method`. That file names `Content-Length`
  zero times. `rust/ja4/src/http.rs:64-68` reads the same field and no body length, and
  `python/ja4h.py:17` decides no frame. **This round read all five FoxIO citations at the
  pinned commit `27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8`, and it moved none of them.**
  **It did move two citations of this repository.** The body of #607 names
  `ja4plus/fingerprinters/ja4h.py:149-151` for the emission, and those three lines hold the
  single-packet path, which runs where the buffer holds no HTTP request. **It moved the
  citation of the port as well**, because the body names `ja4h.go:117-144` and
  `ja4h.go:146-185`, and `Crank-Git/ja4plus-go#455` built the gate after that read.
  **No vector separates the two frames.** A replay of the 38 captures of
  `tests/foxio_vectors/` produces 74 JA4H values, and a body gate on the reassembled path
  produces the same 74. **The two libraries therefore disagree on JA4H for a request whose
  body never completes, and the maintainer holds that difference.** New file
  `tests/test_ja4h_emission_frame_ruling.py` holds 14 cases. Seven read the row, three read
  the module, and four drive the fingerprinter over a request that declares a body of 100
  bytes. The unit suite rises from 5714 collected to 5731, which is 14 cases of the new
  file, 1 case that parametrizes over the tracked Python files, and 2 cases that
  parametrize over the sentences of the register row. It reports 5715 passed, 8 skipped, 8
  xfailed and 114 subtests passed. The conformance suite reports 1676 passed,
  142 skipped and 138 xfailed against the 138 keys of `tests/foxio_deviations.json`, which
  are the counts of round 247. `ruff check ja4plus/ tests/`,
  `ruff format --check ja4plus/ tests/` and `mypy --strict ja4plus/` report no issue.
  **The cases came first and they bite**: against the register with no row they failed 7 of
  14, and each failure read
  `the divergence register holds no row named 'The frame that emits a JA4H value'`.
  **The red-to-green is the reversal.** A body gate after
  `ja4plus/fingerprinters/ja4h.py:156` fails 4 further cases, among them
  `test_a_request_that_declares_a_body_and_carries_none_produces_a_value`. Restore the
  module and all 14 cases pass. No file under `ja4plus/` changed, so no fingerprint moved
  and no output field moved.
- **The divergence register records the JA4L measurement points a QUIC connection holds
  at point D** (#595). Round
  254. **The QUIC path evicts no measurement point, and both libraries hold that
  behaviour.** `_restart_connection` at `ja4plus/fingerprinters/ja4l.py:411` drops every
  measurement point of one connection, and `ja4plus/fingerprinters/ja4l.py:441` is its one
  call site, inside the branch that `ja4plus/fingerprinters/ja4l.py:437` opens on a SYN
  that carries no ACK. `_quic_ja4l` at `ja4plus/fingerprinters/ja4l.py:559-609` calls it
  nowhere. `conn.restart()` of the port sits at `ja4l.go:180` under the same guard, and the
  QUIC path of the port calls it nowhere. **A four-tuple that two QUIC connections reuse
  therefore reports one server value and one client value, and the later connection reports
  none.** **The four FoxIO references split two against two, so rule 1 settles nothing and
  a person decided it.** `wireshark/source/packet-ja4.c:1409` reads the state by the
  `udp.stream` number, `wireshark/source/packet-ja4.c:450-455` zeroes each timestamp on the
  first allocation alone, and `wireshark/source/packet-ja4.c:1412-1434` guards every write
  with `nstime_is_zero`. `rust/ja4/src/stream.rs:206-211` reuses the entry of the same
  number. `python/ja4.py:585-588` completes the client value at point `D` and calls
  `display`, `python/ja4.py:310` calls `clean_cache`, and `python/common.py:85-88` deletes
  the entry. `zeek/ja4l/main.zeek:198` hooks `QUIC::initial_packet`, and the Zeek core
  supplies a new connection record. **This round read all eleven cited lines at the pinned
  commit `27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8`, and it moved none of them.** **It did
  move two citations of this repository.** The body of #595 names
  `ja4plus/fingerprinters/ja4l.py:436` for the call site and `:554-604` for `_quic_ja4l`,
  and the tip holds 441 and 559-609. The row states the lines this round measured.
  **Eviction would break parity in one repository alone**, and it also drops a connection
  that the caller never named, which reaches the exported surface of the port. **No vector
  reaches the rule**, because no capture of `tests/foxio_vectors/` reuses a QUIC
  four-tuple. **Warning: #623 asks what a second QUIC connection over one four-tuple
  reports, and this row decides nothing about it.** #623 stays with the maintainer, because
  an answer that emits a second value moves a fingerprint. **The trigger of the two
  references that evict is the completion of the first connection, and never a
  new-connection signal**, so a reversal states that trigger and it needs a FoxIO source.
  **No file under `ja4plus/` changed, so no fingerprint moved and no output field moved.**
  New file `tests/test_ja4l_quic_eviction_ruling.py` holds 13 cases. Five read the row,
  three read the call sites out of the syntax tree of the module, four drive the
  fingerprinter over two connections on one four-tuple, and one drives
  `_restart_connection` on its own. The unit suite rises from 5698 collected to 5714, which
  is 13 cases of the new file and 3 cases that parametrize over the tracked Python files. It
  reports 5698 passed, 8 skipped, 8 xfailed and 114 subtests passed. The conformance suite reports 1676
  passed, 142 skipped and 138 xfailed against the 138 keys of
  `tests/foxio_deviations.json`, which are the counts of round 247.
  `ruff check ja4plus/ tests/`, `ruff format --check ja4plus/ tests/` and
  `mypy --strict ja4plus/` report no issue. **The cases came first and they bite**: against
  the register with no row they failed 5 of 13, and each failure read
  `the divergence register holds no row named 'The JA4L measurement points a QUIC connection holds at point D'`.
  **The red-to-green is the reversal.** A call to `_restart_connection` after the point `D`
  branch of `_quic_ja4l` fails 4 cases, among them
  `test_a_second_quic_connection_on_one_four_tuple_reports_no_value`. Restore the module
  and all 13 cases pass.
- **Nine citations of `.claude/rules/external-apis.md` name a line that file no longer
  holds, and each one now names the line the sentence stands on** (#679). Round
  246. **Line 95 of that file holds the fragment `reaches it.`**, which is the tail of the
  sentence that bars a Zeek JA4TS value of a capture whose link layer is not Ethernet. The
  sentence the citations quote is `Read no JA4L or JA4LS value of a Zeek baseline as a
  reference value`, and it opens line 124 of the base of this change. **The pair carries a
  second number, `:101`, which names the `q` marker as one of the three Zeek
  divergences**, and that list item stands at line 130. **Both numbers were correct on the
  day a worker wrote them.** Commit `ab4b998` added `tests/test_ja4l_quic_marker.py`, and
  the pin file at that commit holds the quoted sentence on line 95 and the `q` list item
  on line 101. #616 rewrote the interface table of that file and moved both, and #669
  added the Zeek analyzer row and moved both again by one line. **A worker on #665 found
  five of the citations and repaired none of them**, because
  `batch/657-tunnel-icmp-citations` was open and it moved the target. That batch has
  merged, so this round measures a target that stands still. **The #665 row of the
  Changelog table records line 123 for the same sentence, and that record stands.** #669
  landed on `dev` after that measurement, so the sentence moved one line down and this
  round reads 124. **The issue body names five line numbers and this round took none of
  them.** It reads `docs/specs/foxio/JA4L.md:225`, `docs/specs/spec.md:300` and
  `docs/specs/spec.md:751`, and those three sites stand at 236, 303 and 754 on this base,
  because #611 landed on `dev` between the two reads. **The repair reaches nine citation
  instances on seven lines of five files.** They are `ja4plus/fingerprinters/ja4l.py:60`,
  `tests/test_ja4l_quic_marker.py:15` and `:16`, `docs/specs/foxio/JA4L.md:236` and
  `:237`, `docs/specs/spec.md:303`, which carries both numbers, and
  `docs/specs/spec.md:754`, which writes `:95` in full and `:101` in a short form. **A
  repair that moves four of five leaves the class open**, so this round moved every one.
  **The sweep read the whole class and it found no further instance.** 249 lines of the
  repository name a file under `.claude/rules/`. Seven lines carry the form
  `<file>.md:<line>`, and all seven were false. The other 242 name a rules file with no
  line number, and every one of them is a clean negative. No line uses a line-range form,
  a heading-anchor form, or the prose form `line N of`. **This round builds no guard**,
  and #668 holds the open question about which mechanism the project wants. **The two
  classes differ on what a citation is read against.** A citation of `docs/specs/foxio/`
  stands under a pinned comparison section, so it reads the commit that section declares.
  A citation of `.claude/rules/external-apis.md` names no pin, so it reads the working
  tree and it goes stale in the ordinary sense. The maintainer ruled that split on
  2026-08-15. **No ruling moves, because every repair changes a line number and no repair
  changes a word of the rule.** **The change reaches comment lines and prose alone, and no
  fingerprint moves.** One of the nine stands in a comment of
  `ja4plus/fingerprinters/ja4l.py`. A filter that drops every comment line from
  `git diff -U0 -- ja4plus/` reads empty, and `ast.dump` of that module, with the
  docstrings stripped, is equal before the change and after it at 45833 characters. **The
  unit suite reports 5567 passed, 8 skipped, 8 xfailed and 114 subtests passed.** The base
  reports 5566 passed beside one failure, which is
  `tests/test_round_entry_existence.py::test_the_change_set_of_this_branch_records_a_round`,
  and the round entry of this change set clears it. **The conformance suite reports 1676
  passed, 142 skipped and 138 xfailed, which are the counts of the base**, and
  `tests/foxio_deviations.json` holds 138 keys on both sides.
  `ruff check ja4plus/ tests/`, `ruff format --check ja4plus/ tests/` and
  `mypy --strict ja4plus/` each report no issue.

- **The divergence register records the segment one TCP stream refuses at its byte cap**
  (#654). Round
  247. **#620 measured 757 segments here and 750 in the port, on the stream
  `142.250.187.206:443->192.168.2.200:58847` of `http2-with-cookies.pcapng`, and it found
  no cause.** This round found the cause, and the cause is the byte cap alone. **The two
  ports read one feed.** A replay of that capture offers 1336 segments in one order to
  each port, and a replay under a byte cap of 1000000000000 stores all 1336 segments and
  1853328 bytes in each. **One segment separates the two ports, and eight more follow from
  it.** The 750th segment of the feed carries the sequence number 741489929 and 1412
  bytes. `ja4plus/utils/tcp_stream.py:151` reads
  `if stream["bytes"] + len(data) > self.max_stream_bytes`, so this project refuses that
  segment and then admits eight later segments that still fit, which carry 1140 bytes.
  `internal/parser/tcp_stream.go:170` reads `if stream.storedBytes >= r.storedByteBound()`
  and adds the length of no segment, so the port admits that segment and refuses every
  segment after it. **Eight against one is the seven.** **Each port holds a rule the other
  breaks.** This project stores 1048554 bytes, which holds acceptance criterion 1 of #33:
  `One stream holds no more than the configured byte cap, whatever the segment count.` The
  port stores 1048826 bytes, which crosses the cap by 250, and it keeps the contiguous run
  whole. `get_stream` returns 1047414 bytes on this stream and `GetStream` returns
  1048576, so the refusal opens a gap and 1140 stored bytes stand past it. **Rule 2 and
  #33 collide, so this round adopts neither form and the user decides.** FoxIO specifies
  no resource bound, so rule 1 settles nothing, and `Crank-Git/ja4plus-go#567` shipped the
  form of the port. **This divergence moves no fingerprint value.** A replay of all 38
  captures of `tests/foxio_vectors/` through each port reports one stream where the stored
  count differs, and it is the stream above. Both command-line programs read
  `http2-with-cookies.pcapng` and each writes the same seven values, and neither writes a
  JA4H value or a JA4X value, which are the two methods that read the reassembler. **No
  file under `ja4plus/` changed, so no fingerprint moved and no output field moved.**
  `tests/test_tcp_byte_cap_admission_ruling.py` holds the row and the measurement, in 14
  cases. The unit suite rises from 5583 collected to 5600, which is 14 cases of the new
  file and 3 cases that parametrize over the tracked Python files. It reports 5584
  passed, 8 skipped, 8 xfailed and 114 subtests passed. The conformance suite reports 1676 passed,
  142 skipped and 138 xfailed against the 138 keys of `tests/foxio_deviations.json`.
  `ruff check ja4plus/ tests/`, `ruff format --check ja4plus/ tests/` and
  `mypy --strict ja4plus/` report no issue. **The red-to-green is the reversal.** Write
  `if stream["bytes"] >= self.max_stream_bytes` on line 151 and 6 cases fail, and this
  project then reads 750 segments and 1048826 stored bytes, which is the reading of the
  port. Restore the line and all 14 cases pass.
- **The divergence register records the zero sentinel that JA4 and JA4S write for an
  empty list** (#653). Round
  248. **JA4 and JA4S write `000000000000`, and JA4X and JA4H hash an empty list and
  write `e3b0c44298fc`.** The maintainer ruled on 2026-08-15 that the split is correct.
  **Neither image names the sentinel**, so the literal test of #653 settles nothing, and
  two measurements outside the image decide it. **JA4 carries a text specification beside
  its image.** `technical_details/JA4.md` stands at the pinned commit
  `27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8`, line 121 states the rule for JA4_b, line 176
  states it for JA4_c, and lines 122 and 177 state FoxIO's reason. **Four vectors measure
  the JA4 rule.** 4 of the 167 JA4 values of the FoxIO Python expected-output files read
  `t10d230100_6a57a6f57151_000000000000`, one in `https3-301-get.pcap.json` and three in
  `socks-https-example.pcap.json`. **All four references write the sentinel for an empty
  JA4S extension list, and none dissents**, which is the difference from JA4X and JA4H,
  where the references split two against two. **This round read every citation at its
  source, and it moved two.** Each move reaches the JA4H contrast and neither reaches a
  JA4 or JA4S citation. `wireshark/source/packet-ja4.c:640` holds the version and referer
  arguments, and `wireshark/source/packet-ja4.c:629-630` computes that hash.
  `ja4plus/fingerprinters/ja4h.py:483` holds a docstring sentence, and
  `ja4plus/fingerprinters/ja4h.py:534` holds the hash. **No file of this repository
  carried either wrong citation.** **The corpus cost is eight conformance cases and not
  four, and this round measured it live.** A hash in place of the three sentinel lines
  fails 8 cases of `tests/test_spec_validation.py` over the same four streams, because the
  `JA4_o` value of each stream carries the sentinel too, and it fails 5 of the 21 new
  cases. A restore returns both suites to the counts of the base. **No file under
  `ja4plus/` changes and no fingerprint moves.** New file
  `tests/test_empty_list_sentinel_ruling.py` holds twenty-one cases over the row, the three
  code lines and the four vectors. The unit suite reports 5591 passed, 8 skipped and 8
  xfailed against a base of 5567 passed, and the conformance suite reports the counts of
  the base with `tests/foxio_deviations.json` at 138 keys. **The passing count rises by 24
  while the new file holds 21 cases**, because several modules of this suite parametrize
  over the tracked corpus rather than over a fixed list. `tests/test_ruling_vocabulary.py`
  is one of them, and it reads every tracked Python source and the prose of every tracked
  page. **This round states the two measured totals and it attributes no case beyond the
  new file.**
- **`tests/test_foxio_rust_parity.py` reads the `ja4ssh` block of a FoxIO Rust snapshot,
  and it compares both JA4SSH values that block holds** (#671). Round
  242. **`read_rust_snapshot` of `tests/test_foxio_rust_parity.py` entered the `tls_certs`
  block and the `http` block**, so the 2 `ja4ssh` values reached no case. #638 counted them
  in a sweep of all eleven local snapshots, and one snapshot holds such a block:
  `tests/foxio_vectors/rust_expected/ja4__insta@ssh2.pcapng.snap:215-217` writes them on
  stream 14. **The `ja4ssh` block names no field**, because it writes each value as a bare
  list item at the two-space level, so the reader takes a value from the block it stands
  in. **JA4SSH emits one value for each window**, so one entry of the block is one window
  and the occurrence is the position of that window. **The two values rest on different
  references, and `ja4plus` matches the snapshot on both.** The FoxIO Python file publishes
  `c36s36_c76s124_c74s5` for the first window, the snapshot holds that same value, and
  `tests/test_spec_validation.py` already compares it. The FoxIO Python file publishes
  `c36s36_c0s0_c2s0` for the second window, and #97 declines that value under
  `"capability": false`, which is a value decline. **The precedence exception of
  `.claude/rules/external-apis.md` therefore gives the second window to the FoxIO Rust
  snapshot and the Zeek baseline**, which both hold `c36s52_c42s76_c51s2`.
  `tests/test_precedence_exception.py` records that row as one of the 6 the exception
  reaches. **`ja4plus` produces `c36s36_c76s124_c74s5` and `c36s52_c42s76_c51s2`, so
  neither window deviates and the register moves nowhere.** **#214 made this project emit
  the window a connection holds open when the capture ends, and it rested on an agreement
  no case measured.** The new class holds that measurement, and
  `docs/specs/foxio/JA4SSH.md` states the reading it now covers. **This module keys no
  JA4SSH case against the register**, because a mark on the second window would xfail a
  case that passes, and `strict=True` fails the suite on such a pass. **No file under
  `ja4plus/` changed, so no fingerprint moved and no output field moved.** The conformance
  suite rises from 1660 passed to 1671 passed, with 142 skipped and 138 xfailed against
  the 138 keys of `tests/foxio_deviations.json`. The unit suite reports 5519 passed, 8
  skipped, 8 xfailed and 114 subtests passed before and after, because the 11 new cases
  carry the `spec_validation` marker. `ruff check ja4plus/ tests/`,
  `ruff format --check ja4plus/ tests/` and `mypy --strict ja4plus/` report no issue.
  **The red-to-green is the value case.** Write `c36s52_c42s76_c51s3` in place of the
  second snapshot value and 2 cases fail, one of them reporting
  `rust=c36s52_c42s76_c51s3 ja4plus=c36s52_c42s76_c51s2`. Write
  `c36s36_c76s124_c74s6` in place of the first one and 2 cases fail the same way. Restore
  the snapshot and the module reports 230 passed and 1 xfailed.
- **The FoxIO Rust parity module reads the `http` block, and it compares five of the six
  JA4H values it holds** (#670). Round
  241. **`read_rust_snapshot` of `tests/test_foxio_rust_parity.py` entered the `tls_certs`
  block alone**, so the 6 `ja4h` values of the `http` block reached no case. #638 counted
  them in a sweep of all eleven local snapshots. The reader now enters both nested blocks,
  and `RustStream` carries the JA4H values of a stream beside its JA4X values. **The six
  values sit in five snapshots**: `chrome-cloudflare-quic-with-secrets.pcapng` holds 1,
  `https-connect.pcap` holds 1, `latest.pcapng` holds 1, `ssh2.pcapng` holds 2 and
  `tls3.pcapng` holds 1. **Five of the six agree across all three producers.** The FoxIO
  Rust snapshot, the FoxIO Python expected-output file and `ja4plus` each hold
  `co10nn010000_b8bcd45ac095_000000000000_000000000000` on `https-connect.pcap`,
  `ge11nn07enus_3e3b55d61660_000000000000_000000000000` on `latest.pcapng` and on
  `tls3.pcapng`, and `ge11nn030000_9ab90a797ba7_000000000000_000000000000` on both streams
  of `ssh2.pcapng`. **The sixth value reaches no comparison, and the register already
  declines it.** `chrome-cloudflare-quic-with-secrets.pcapng` stream 0 on port 57098 reads
  `ge20nn16enus_0f5a7a41a252_000000000000_000000000000` in the Rust snapshot and
  `ge20nn12enus_60f823d07c94_000000000000_000000000000` in the Python file, and `ja4plus`
  produces no JA4H value there. The capture carries the TLS secrets, both references
  decrypt the QUIC traffic, and `ja4plus` reads no encrypted request under the ruling
  Changelog round 26 settled. `tests/foxio_deviations.json` holds
  `chrome-cloudflare-quic-with-secrets.pcapng/0:57098/JA4H.1` against #129 with
  `"capability": true`, and `http_capability_decline` reads that field rather than the
  prose of the cause. **The two FoxIO references disagree on that one value as well**, and
  `.claude/rules/external-apis.md` gives such a stream to `python/test/testdata/`, so the
  Rust value decides nothing there. **The #138 omission rule reaches none of the six**,
  because the Python file publishes a JA4H value on every one of the six streams. This
  module is therefore a second reference on a value `tests/test_spec_validation.py`
  already compares, and it adds no register key, so no case here carries a mark. **No
  snapshot writes a `ja4h_r` field**, so the comparison reaches no raw form. `ja4plus`
  publishes the original-order raw form as `JA4H_ro`, `tests/conformance_index.py` indexes
  it, and the five comparable streams produce the `JA4H_ro` value the Python file holds.
  New classes `TestTheJa4hValuesTheRustSnapshotHolds` and
  `TestTheQuicStreamTheRegisterDeclines` hold ten cases and five JA4H comparisons. **The
  comparison discriminates**: a snapshot value of `ge11nn07enus_3e3b55d61661` on
  `latest.pcapng` reads 1 failed and 15 passed, and the restored value reads 16 passed.
  **No file under `ja4plus/` changes and no fingerprint moves.** The conformance suite
  reports 1642 passed, 142 skipped and 138 xfailed before the change, and 1660 passed, 142
  skipped and 138 xfailed after it. `tests/foxio_deviations.json` holds 138 keys against
  138 xfailed cases. #671 reads the JA4SSH values of the same file and it follows this
  round.
- **The lookup reads both forms of an empty-list value** (#639). Round
  243. **FoxIO builds `ja4plus-mapping.csv` from its own implementations, and the Rust one
  writes `000000000000` for an empty list.** This project hashes an empty list instead,
  under the ruling of 2026-08-14, so it writes `e3b0c44298fc` where a row of that file
  holds the zero sentinel. Three rows of the bundled file therefore reached no value this
  library produces: `ja4plus/data/ja4plus-mapping.csv:26` and `:27` for Sliver/Havoc C2
  Server, and `:35` for Qakbot C2. **All three name malicious tooling, so the loss was a
  detection loss.** **The mapping file is FoxIO published data, so this round corrects no
  row of it and forks no upstream file.** The maintainer ruled on 2026-08-15: the lookup
  reads the two forms as one value. **`000000000000` does not name one thing across JA4+,
  and that constraint decides the whole shape of the change.** It names an empty object
  identifier list in every JA4X part, and it names an empty header list in part b of JA4H,
  which the ruling of 2026-08-14 moved. **It names `no cookie` in part c and part d of
  JA4H, which R17 and R27 of `docs/specs/foxio/JA4H.md` rule a value in its own right.**
  R18 is a rank 1 rule and it names no sentinel for the hashed part, so the two forms were
  never synonyms in those two parts and a blanket fallback would map a real value onto an
  unrelated one. **The fallback therefore reaches the parts the ruling of 2026-08-14
  moved, and no other part.** New table `_EMPTY_LIST_PARTS` of `ja4plus/ja4db.py` holds
  the part count and the part indices of `ja4x` and `ja4h`, and it holds no other method.
  **The code refuses part c and part d by construction and not by a comment**, because the
  key of that table is the column name the mapping file gives each row, and the index
  tuple for `ja4h` names index 1 alone. No reading of a fingerprint string decides which
  part the ruling reaches, so a JA4 value and a JA4S value gain no alias either, and each
  of those two still writes the zero sentinel for an empty list. **New function
  `_empty_list_aliases` builds one alias mapping when the client reads the mapping file**,
  and `_do_lookup` reads that mapping after the mapping file and before the lookup
  service. **Every public lookup path reads `_do_lookup`**, so `JA4DBClient.lookup`,
  `JA4DBClient.lookup_many` and the module-level `lookup` all reach the alias, and a
  caller cannot tell which path it took. **The alias mapping stands apart from the entries
  of the file**, because `db info` reports `len(db)` under FR-db-enrichment-11 and an
  alias inside that mapping would report an entry count the file does not hold. **The
  remote lookup reads no alias**, because `ja4db.com` holds its own database and a second
  request would double the disclosure that #57 exists to bound. **A value that holds an
  empty list at two parts reads both of them**, so `_empty_list_alias_forms` writes every
  combination of the open parts and not one part at a time. **A read of 2026-08-15
  measured the reach.** The bundled mapping file holds 70 entries and exactly three gain
  an alias, which are the three rows above. **Seven JA4H rows of that file hold the
  sentinel, every one of them in part c or part d, and none of the seven gains an alias.**
  **The corpus measurement reports that no lookup of a committed capture changes.** The 31
  distinct JA4X values of `tests/foxio_vectors/*.json` carry the sentinel 0 times and the
  empty-list hash 0 times, which agrees with the 0 of 120 that #619 measured. **114 of the
  151 JA4H values of the committed corpus carry the sentinel in part c or part d**, and
  every one of them is a value that a blanket fallback would have moved; 0 of the 151 gain
  a match. One value carries the empty-list hash in part b, which agrees with the 1 of 215
  that #612 measured, and it gains no match because no row of the mapping file holds the
  sentinel in part b. **This round moves no fingerprint**, and `git diff --stat ja4plus/`
  names `ja4plus/ja4db.py` alone. The conformance suite reports the counts of its base, and
  `tests/foxio_deviations.json` holds 138 keys against 138 xfailed cases on both sides.
  **New file `tests/test_ja4db_empty_list_alias.py` holds 33 cases**, and the failing case
  came first: on the base commit `test_an_empty_issuer_list_matches_the_first_sliver_row`
  and `test_an_empty_extension_list_matches_the_qakbot_row` each reported
  `AssertionError: assert None is not None`, while
  `test_a_sentinel_in_part_c_of_ja4h_gains_no_match` already passed and it passes still.
  `docs/specs/features/07-db-enrichment.md` gains FR-db-enrichment-18, FR-db-enrichment-19
  and the section `### The lookup reads both forms of an empty-list value`, and
  `docs/api_reference.md` states the same table for a caller.

- **The divergence register records the JA4T emission model of the two libraries** (#667).
  Round
  244. **`ja4plus` emits one JA4T value for one connection, and `ja4plus-go` emits one for
  each frame that carries a readable SYN header.** **The values agree and the emission
  model differs.** #610 measured the divergence while it built the reader of the TCP header
  an ICMP error message quotes, and no register row held it. **This round re-measured every
  number against `tests/foxio_vectors/ssh2.pcapng`, which holds 1391 frames.**
  `quoted_tcp_header` reads 31 frames whose quoted header is a SYN that carries no ACK, and
  those 31 frames report 10 connections. One `JA4TFingerprinter` over the whole capture
  produces 19 JA4T values, and 0 of them come from a quoted frame, because a captured SYN
  of each of the 10 connections already produced the value. `generate_ja4t` with no
  connection table produces 31 values, and all 31 hold `64240_2-1-3-1-1-4_1460_8`.
  `ja4t_icmp_quoted_test.go:16` of the port states the same count and the same value.
  **R9 of `docs/specs/foxio/JA4T.md` gives one value to one connection, and D4 of #215
  built the connection table that holds it.** A value for each of the 31 frames repeats the
  value that 10 captured SYN packets already produced, which `.claude/rules/conformance.md`
  declines under its second shape. **Neither parity rule reaches this divergence.** No
  FoxIO reference states how often one connection reports, so rule 1 settles nothing, and
  both libraries shipped opposite readings, so rule 2 names no first mover. **This round
  moves no fingerprint value and it edits no file under `ja4plus/`.** The unit suite
  collected 5583 cases before the round and 5599 after, the conformance suite collects 1927
  before and after, and `tests/foxio_deviations.json` holds 138 keys before and after.
  **This branch then took `batch/686-lookup-and-guard` again, because #639 landed under
  it**, and the unit suite reads 5653 cases on that base and 5669 with this round. **The
  new file holds 13 of those 16 cases, and the other 3 are parameters rather than new
  cases.** `tests/test_documented_method_count.py`, `tests/test_ruling_vocabulary.py`
  and `tests/test_statistics_thread_term.py` each hold one case that runs over every Python
  file of the tree, so a new file adds one parameter to each. **This round edits no line of
  those three files.**
  **The port holds no matching record**, because the `## Parity with ja4plus` register of
  `Crank-Git/ja4plus-go` states no row for the emission model, and the project manager
  files the port half there. `tests/test_ja4t_emission_model_ruling.py` holds the row and
  both emission models. **A reversal of the connection gate at
  `ja4plus/fingerprinters/ja4t.py:178` fails 3 cases of that file, and a deletion of the
  row fails 5.** The ruling is reversible, and a reversal changes both repositories.
- **Every repository-owned citation of the transcription pages reads the commit its
  section pins** (#668). Round
  245. **A `file:line` citation of a file this repository owns goes stale on every change
  above the cited line, and nothing reported it.** #600 moved one line of `ja4h.py` and its
  review lens found one falsified citation of `docs/implementation_notes.md`, because the
  lens read the diff. **The title and the body of #668 state 37 stale citations of
  `docs/specs/foxio/JA4H.md`, and that is false.** `docs/specs/foxio/JA4H.md:358` declares
  that its comparison reads the source at commit `1a87f45`, and 50 of the 52
  repository-owned citations of that page are correct there. **Zero agree with the working
  tree, which is the correct state of a pinned citation rather than a defect.** A reader
  that held all 282 citations against the tree would have failed 253 true ones. **The
  maintainer ruled answer A on 2026-08-15: the pins stand and the guard reads each citation
  at the commit its section declares.** The ruling also settled the two pin forms answer A
  left open. **The guard therefore reads two classes, and the section a citation stands in
  decides the class, never the file it names.** A citation under a pin declaration reads
  that commit through `git show <commit>:<path>`, and a citation under no pin declaration
  reads the working tree. **A pin declaration is a sentence that opens with `The comparison
  below reads`**, names one or more paths under `ja4plus/`, and names one commit. It governs
  every citation of those paths to the next declaration or to the next `## ` heading. **A
  table cell that names its own commit overrides the declaration above it**, because the
  cell is the nearer statement. **The override reaches that one cell and never the whole
  row**, which the self-review of this round raised and two lenses found independently. A
  Reading cell of the comparison tables narrates a FoxIO commit in prose, so a reader of the
  whole row would take that commit for the pin of a citation the row carries in another
  cell. `_cell_of` reads the text between the pipe characters that surround the citation,
  and one case holds a row whose Reading cell names `dcb43fc` while the citation keeps
  `1a87f45`. **That rule needs no list a person keeps by hand.** New file
  `tests/foxio_citation_lines.py` holds the reader and new file
  `tests/test_foxio_citation_lines.py` holds fifteen cases against it. **The condition is
  that the file holds the cited line at the read the citation declares**, and a range
  citation states two lines and both must exist. **The census reports every page, including
  the six that came back clean**, because a sweep that names what it found alone cannot be
  told from one that never ran: `JA4D.md` 63 pinned and 1 unpinned, `JA4H.md` 50 and 2,
  `JA4L.md` 40 and 1, `JA4S.md` 29 and 5, `JA4SSH.md` 31 and 5, `JA4T.md` 9 and 1,
  `JA4X.md` 31 and 6, `README.md` 0 and 0, `deleted-text-specifications.md` 0 and 7, and
  `zeek.md` 0 and 1. **282 citations, 253 pinned and 29 unpinned.** **Ten citations were
  wrong, and every one of them was right at a commit the page did not name.** The maintainer
  named nine and the range check found the tenth. `docs/specs/foxio/JA4H.md:400` cites
  `ja4h.py:484` where `ja4h.py` holds 436 lines at `1a87f45`, and that line holds
  `part_b = hashlib.sha256(headers_str.encode()).hexdigest()[:12]` at `dcb43fc`, which
  landed the R19 ruling of 2026-08-14 after the page took its pin. The cell now names
  `dcb43fc` and the line number did not move. **The nine numbers of the `JA4TS — the fields
  that agree` table describe `bec84dd4`, and `ja4ts.py` holds 95 lines at the declared
  `3c01c94`**, which corroborates #658. **No remote branch reaches `bec84dd4`, so the clone
  of depth 1 on the runner cannot fetch it**, and this round re-read the nine at `0d3480e`
  instead, which is the last commit of `dev` at which `ja4ts.py` holds every field that
  table names. **`docs/specs/foxio/JA4D.md` pinned by issue as `after #231`, which no case
  can resolve.** `6605a85` is the last commit of #231 and no remote branch reaches it
  either, so the page names `ce2fa544`, which is the first commit of `dev` that carries both
  files byte for byte as `6605a85` left them. `git rev-parse` reports the same blob
  identifier `255dbfcc4e131aceeac77e7e43036bab3268d5ed` at both commits, so every line
  number of that section reads the same at either one. **The tenth defect is
  `ja4d6.py:298-304`, a range whose last line overran a file of 300 lines**, and it now
  reads `ja4d6.py:293-300`, which holds `process_packet` and `cleanup_connection`. **A
  first-line check would have passed it, and the range check refused it.**
  `.github/workflows/test.yml` gains the step `Fetch the commits the transcription pages
  pin`, which carries the seven pins to the runner, because the clone of depth 1 reaches
  none of them. **The step runs one `git fetch` command with seven refspecs**, under the
  rule #586 measured: each fetch of a shallow clone rewrites `.git/shallow` and a second one
  then fails. **It names the whole identifier of each commit**, because #528 measured that
  git resolves no abbreviation at the remote. **Every one of the seven is reachable from
  `dev`, so no tag has to hold one**, and one case reads the list of the workflow against
  the pins the pages declare. `tests/test_round_entry_existence.py` gains the fourth step to
  `FETCH_STEPS`. **Two reversals prove the guard discriminates in both classes.** A citation
  of line 99999 under the pin of `docs/specs/foxio/JA4H.md` reported
  `ja4plus/fingerprinters/ja4h.py holds 436 lines at commit 1a87f45`, and one under no pin
  on `docs/specs/foxio/zeek.md` reported
  `ja4plus/fingerprinters/ja4l.py holds 658 lines at the working tree`. **Each class also
  carries a control**, because a guard that refuses everything proves nothing. **This reader
  stands beside `tests/test_ja4t_citation_lines.py` and it replaces nothing.** That file
  reads a FoxIO citation at the FoxIO pin against a recorded source line, because this
  repository holds no copy of `wireshark/source/packet-ja4.c`. **A reader that merged the
  two would read a FoxIO path against a commit of this repository and a path of this
  repository against the FoxIO pin, and neither one resolves.** **This round changes no file
  under `ja4plus/`**, and `git diff --stat ja4plus/` reports nothing. **`docs/implementation_notes.md`
  stays uncovered**, because the reader reads `docs/specs/foxio/` alone and #600 falsified a
  citation of that file. **A read of 2026-08-15 measures 19 repository-owned citations
  there, 0 past the end of their file and 5 naming a blank line or a comment line**, and
  #690 holds them.

- **The interface table names the Wireshark version and the Zeek version that the FoxIO
  pin records** (#616). Round
  235. **The Wireshark row read `Release 4.4.2`, and no file of the pin
  `27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8` records that version.**
  `.github/workflows/wireshark-release.yml:15`, `:30` and `:55` build the FoxIO plugin at
  `v4.6.0`, and the row now reads `v4.6.0`. **The table held no row for the Zeek analyzer
  at all**, because `FoxIO Zeek package` names the FoxIO package and not the host that
  runs it. `.github/workflows/zeek-test.yml:21` reads `image: zeek/zeek:8.0.0`, and a new
  row names `8.0.0`. `Crank-Git/ja4plus-go#537` took the same two readings, so the two
  repositories name one Wireshark version and one Zeek version again. **This round
  measured whether the move of a version pin moves a line citation, and it moves none.**
  A `file:line` citation is meaningless without the version it was read at, so the round
  read every citation of a Wireshark file in this repository before it moved the row.
  **The FoxIO pin and the Wireshark row pin two different repositories, and 156 of the 161
  citations belong to the first one.** `wireshark/source/packet-ja4.c` is a file of the
  FoxIO repository, so the FoxIO pin decides its lines and the Wireshark row reaches
  `epan/dissectors/` alone. The 26 entries of `RECORDED_CITATIONS` in
  `tests/test_ja4t_citation_lines.py` therefore stand unmoved, and so does the
  `packet-ja4.c:1266` citation of the #603 divergence register row. **Five sites cite a
  core dissector, and no one of the five carries a line number.** Each names a `#define`
  instead: `epan/dissectors/packet-dhcp.c` states
  `#define DHCP_UDP_PORT_RANGE  "67-68,4011"` and `epan/dissectors/packet-dhcpv6.c`
  states `#define UDP_PORT_DHCPV6_RANGE      "546-547"`. **Both statements are
  byte-identical at release 4.4.2 and at `v4.6.0`**, read at `:1047` and at `:396` of the
  second version, so D1 and D7 of `docs/specs/foxio/JA4D.md` stand and no ruling of that
  page moves. `docs/specs/foxio/JA4D.md` keeps its two 2026-08-08 evidence lines and it
  gains one read of each file at `v4.6.0`. **The round moved no file under `ja4plus/` and
  no fingerprint.** **Two code comments state a version this round leaves behind, and #665
  holds them.** `ja4plus/fingerprinters/ja4d.py:58` and
  `ja4plus/fingerprinters/ja4d6.py:279` each read
  `at Wireshark 4.4.2, which .claude/rules/external-apis.md pins`, and the second clause of
  that sentence is now false.

- **R10 of the JA4T transcription cites the line that holds the dissector flag test**
  (#637). Round
  233. **`wireshark/source/packet-ja4.c:1266` reads `if (tcp_flags == 0x02) {`**, and line
  1265 above it holds the comment `// SYN for this stream - signal JA4T`. R10 cited that
  comment, so a reader who followed the citation landed above the test it names.
  **A citation that names a comment is a class of defect, and this round read the whole
  page.** It read 42 citation sites of `docs/specs/foxio/JA4T.md` against the pinned commit
  `27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8`, and it moved 6. **Four of the six named a
  comment line.** R8 cited `wireshark/source/packet-ja4.c:1265` and the prose `Line 1278`,
  R10 cited `wireshark/source/packet-ja4.c:1265`, and the D7 paragraph cited
  `wireshark/source/packet-ja4.c:1295`. **Two of the six named a code line that carries no
  fact the sentence states.** R11 cited `wireshark/source/packet-ja4.c:664` for the test
  `data->window_scale == 0`, which stands at `wireshark/source/packet-ja4.c:668`, and an
  R13 paragraph cited `wireshark/source/packet-ja4.c:1599` for the write of the `JA4TS`
  field, which stands at `wireshark/source/packet-ja4.c:1608`. **The other 36 sites read
  correct, and this round moved none of them.** The page cites `rust/ja4/src/tcp.rs` by
  function name alone, so no citation of that file carries a line number. **The repair
  agrees with the divergence register row of #603**, which cites
  `wireshark/source/packet-ja4.c:1266`. That row stated the defect in the present tense, so
  this round moved the sentence to the past. **The port carries the same shape at R29 of
  its own `docs/specs/foxio/JA4T.md`.** It cites `rust/ja4/src/tcp.rs:153`, which holds the
  comment `// SYN + ECN (ECE + CWR)`, and the assertion `assert!(is_initial_syn(0xC2));`
  stands at `rust/ja4/src/tcp.rs:154`. **This repository edits no file of the port**, so
  the port half needs its own issue there. **This round changes no line of `ja4plus`.** New
  file `tests/test_ja4t_citation_lines.py` holds eight cases over the recorded citations,
  and a restore of `wireshark/source/packet-ja4.c:1265` fails three of them. **The
  in-repository citations of the same page reach no case here, and #658 holds them.**
- **The JA4D and JA4D6 branches read the innermost UDP layer of a packet** (#646). Round
  232. **`ja4plus/fingerprinters/ja4d.py:198` and `ja4plus/fingerprinters/ja4d6.py:267`
  each read `udp = packet.getlayer(UDP)`.** `Packet.getlayer` takes the layer count as its
  second parameter `nb`, which defaults to 1, so it returns the first layer of the class
  counting from the outside, and on a tunneled packet that layer is the UDP header of the
  tunnel. **Both branches now read `innermost_layer(packet, (UDP,))`**, which
  `ja4plus/utils/tunnels.py:50` publishes and which `ja4plus/utils/packet_utils.py:107`
  already reads for the reported port pair. **The defect shape of these two methods is an
  absent value, and it is not a wrong one.** Each method reads a port range before it reads
  the payload, `ja4d.py` matches 67, 68 and 4011, and `ja4d6.py` matches 546 and 547. A
  tunnel port is none of those five, so the outer header failed the port test and the
  method returned None. **The QUIC branches that #594 repaired held no port test**, so they
  decoded the tunnel header bytes instead, and #594 filed this issue rather than widen its
  own scope. **No committed fingerprint moves.** A replay of the 38 captures of
  `tests/foxio_vectors/` produced 4 JA4D values and 6 JA4D6 values before the change and
  after it, and the SHA-256 of the whole record read
  `c0f751b74793e997b8e184c4fed7b76374af71a0f349458b51571a02b0aa7e8b` on both runs. That set
  holds `gre-sample.pcap`, `gre-erspan-vxlan.pcap` and `tcpdump-geneve.pcap`, which are the
  three tunneled captures, and none of the three carries DHCP. **The corpus holds 4 DHCPv4
  messages and 6 DHCPv6 messages**, each on the ports its method matches, and #615 measured
  the first count. **No capture of the FoxIO corpus carries DHCP inside a tunnel**, so no
  vector separates the two behaviours and the proving case is constructed. New file
  `tests/test_dhcp_tunnel_inner_udp.py` holds six cases. It builds one DHCPv4 Discover and
  one DHCPv6 Solicit inside a VXLAN tunnel, and it compares each value against the
  untunneled packet that carries the same message bytes. **The four tunneled cases failed
  against `getlayer` and they pass against `innermost_layer`**, and the untunneled control
  of each pair passed in both runs, so two absent values pass no case. The two remaining
  cases read the builder, and they hold the outer ports 40000 and 4789 against the inner
  ports, so a packet whose outer header already names a DHCP port measures nothing.
  **The result keeps its form**, which is the outer address pair with the inner port pair.
  #242 decided that form and this round moves the port half alone. **The change adds no
  unbounded walk.** `innermost_layer` walks `layer.payload` until `NoPayload`, it indexes
  nothing and it reads no length field of the packet, so the chain is finite whenever the
  dissection finished. #594 established that reading and this round checked it again.
- **The JA4T reader reads the TCP header that an ICMP error message quotes** (#610).
  Round
  234. **`ja4plus/fingerprinters/ja4t.py:153` read `if not packet.haslayer(TCP): return
  None`**, and `scapy` decodes a quoted header as `IPerror` and `TCPerror`, so that test
  reported false and the reader produced nothing. New file
  `ja4plus/utils/icmp_quoted.py` reads the quoted datagram, and
  `_generate_from_quoted_header` of `ja4plus/fingerprinters/ja4t.py` calls it. **The
  maintainer ruled on 2026-08-14, under `Crank-Git/ja4plus-go#484`**, and
  `Crank-Git/ja4plus-go#494` built the Go half in `internal/parser/icmp_quoted.go`.
  `wireshark/source/packet-ja4.c:1261` matches the field abbreviation `tcp.flags`
  anywhere in the protocol tree, so the dissector writes a JA4T value for such a frame.
  **The reader reads five ICMP types, and RFC 792 names them.** They are `3` destination
  unreachable, `4` source quench, `5` redirect, `11` time exceeded and `12` parameter
  problem. The Go half reads the same five. **The quoted datagram is hostile input, and
  the
  reader bounds four length fields before every slice.** `read_quoted_header` bounds the
  IP header length, it keeps the carried length where the IP total length declares more,
  it bounds the TCP data offset, and `read_options` of `ja4plus/utils/tcp_options.py`
  bounds the option list. It returns nothing for an IP version other than 4, for a
  protocol other than TCP and for a later fragment. **The reader calls no `scapy`
  dissector on the quoted datagram.** `TCP(bytes)` raises `struct.error`, which
  `generate_ja4t` catches nowhere, and a run of 200000 random 20-byte to 60-byte headers
  raised it 9 times. **R9 gives one value to one connection, and the key reads the quoted
  header.** The outer address pair of the message names a router and the client, so it
  names no endpoint of the connection the value describes. **This round measured the
  corpus, and it moves no fingerprint value.** `ssh2.pcapng` carries 32 ICMP messages, 31
  of them quote a SYN and frame 197 quotes an ACK, and those 31 messages report 10
  connections. A captured SYN of every one of the 10 already reached the reader, so R9
  suppresses all 31 and a replay of the 38 captures of `tests/foxio_vectors/` reads the
  same 64 JA4T values before and after. **The dissector writes one value for each frame
  and this project writes one for each connection, and this round records that
  difference.** `tests/foxio_vectors/wireshark_expected/ssh2.pcapng.json` holds 75
  `ja4.ja4t` values over 136 frames, and `ja4plus` writes 19 for that capture. New file
  `tests/test_ja4t_icmp_quoted.py` holds thirty cases and new file
  `tests/fuzz/test_icmp_quoted_header.py` holds one hundred and two cases. A restore of
  the `haslayer(TCP)` guard fails eleven of the thirty and fifty of the one hundred and
  two. The `## Terms` table of `docs/specs/spec.md` gains three rows: `ICMP error
  message`, `quoted datagram` and `quoted header`.
- **Two falsified sentences now state the measurement, and a sweep found three more**
  (#611). Round
  239. **A worker of `Crank-Git/ja4plus-go` read this repository at tag `v1.1.0` and it
  found both**, and its issue is `Crank-Git/ja4plus-go#376`. **The first sentence names the
  wrong line of the FoxIO reference.** The cause text of the five JA4L method-filter
  entries of `tests/foxio_deviations.json` read `python/ja4.py:339` runs
  `delete_keys(['JA4L-S','JA4L-C'], final)`. This round fetched `python/ja4.py` at the
  pinned commit `27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8` and read the two lines: line 339
  holds `if 'ja4l' not in output_types:` and line 340 holds the call. **The call is the
  line that deletes the key, so every live citation now reads 340.** The round moved ten
  occurrences in the register, one live row of the `Divergence register` table of
  `docs/specs/spec.md`, and two citations of `docs/specs/foxio/JA4L.md`. **The register
  holds 138 keys before the change and 138 after it**, and the conformance suite reports
  138 `xfailed` on both sides. **The round rewrote no dated record**, so `CHANGELOG.md` and
  the `## Changelog` table keep the line number each past round wrote. **The second
  sentence states a count that the corpus outgrew.** `docs/specs/foxio/JA4L.md` stated
  twice that `tests/foxio_vectors/wireshark_expected/` holds two files and that neither
  carries a JA4L key. #116 added those two files, and #531 raised the directory to 26
  files. **A read of 2026-08-15 measures 26 files, 15 of them carrying a `ja4.ja4l` key,
  and 44 `ja4.ja4l` values of which every one carries three parts.** The round corrected
  both sentences in place, and it quoted each superseded wording under a block quote rather
  than erase it. **The correction moves no ruling.** D1 rests on the count of the 114 JA4L
  values of `tests/foxio_vectors/*.json`, this round re-measured that count at 114, and
  every one of them holds two parts. **A count stated as a standing fact goes stale on the
  day the corpus grows, so the round swept the class rather than repair two instances.**
  The sweep read 21 count claims of `docs/specs/foxio/` against the tree, and it found 3
  more false. `docs/specs/foxio/JA4X.md` states `tests/foxio_vectors/rust_expected/` at ten
  snapshots on two sentences, and the directory holds 11 since #242 added
  `ja4__insta@gre-erspan-vxlan.pcap.snap`. That snapshot holds no JA4X value, so the other
  four rows of the same table stand. `docs/specs/foxio/JA4SSH.md` states ten JA4SSH
  register entries under three issues, and the register holds 14 under four, because #214
  registered 5 after the section was written. **The round corrected all three and it
  reopened no decline.** The 18 clean negatives include the 89 JA4H values across 11
  captures, the 114 JA4L values across 24 captures, the 194 JA4S values, the 58 JA4TS
  values of 24 Wireshark files, the 60 JA4X values across 11 files, and the zero JA4D
  entries of the register. New file `tests/test_wireshark_expected_counts.py` holds twelve
  cases, and each one measures the tree and requires the document to state the measured
  number, so the next growth of the corpus fails a run. **This round changes no file under
  `ja4plus/`.**

- **The concurrency page states that one packet dated in the future evicts every entry of
  a state table** (#618). Round
  238. **`ja4plus/utils/state_table.py:414` reads
  `if now - entry[_LAST_SEEN] > self.max_connection_age:` inside the loop at line 411, and
  `now` is the timestamp of the packet that arrives.** One packet dated far in the future
  therefore ages every entry at once, and the age pass evicts all of them. **A packet
  carries its own timestamp, so a sender influences that input**, and a capture file the
  operator did not produce is the reachable case. **The maintainer ruled answer 1 on
  2026-08-14**, on `Crank-Git/ja4plus-go#577` and on #618, so both projects accept the
  property and document it and no line of the age pass changes. Each declined answer
  invents a rule that no FoxIO source states. A monotonic clock diverges from the packet
  clock on a replayed capture, a bound on the jump needs a number that no source justifies,
  and an age against the highest timestamp seen bounds the forward jump alone. **A repair
  in one implementation alone gives the two implementations two age clocks**, which the
  parity rules of `CLAUDE.md` exist to prevent. **`docs/concurrency.md` gains the section
  `## One packet dated in the future evicts every entry`.** It states the property, names
  the reachable case, gives the reason this project accepts it, and states what the
  property costs. **The section states the shard qualifier too.** `evict_aged` holds the
  entries of another thread, at `ja4plus/utils/state_table.py:412`, so a sharded caller
  loses the entries of the thread that reads the packet and every entry that the wall
  clock dated, and a caller that runs one thread loses every entry. **The eviction removes fingerprinting state, so a run answers with fewer
  fingerprints rather than with wrong ones**, and the entry count bound holds the memory
  whatever timestamp a packet carries, because that bound reads the recency order and no
  timestamp. **No line of `ja4plus/` changes, and `git diff --stat ja4plus/` reports
  nothing.** **New file `tests/test_future_dated_packet_eviction.py` holds four cases**,
  and they read the behaviour rather than the sentence alone. **One reversal measures
  them.** A bound of `now` to the newest last-seen time of the entries, written into
  `evict_aged` before the loop, fails
  `test_one_packet_dated_far_in_the_future_evicts_every_entry` and
  `test_one_packet_dated_in_the_future_evicts_an_entry_the_next_packet_needs`, and it
  leaves the control case and the documentation case green. Following #51,
  `inspect.getsource` of the loaded method in a fresh interpreter reported the mutation
  present before the run and absent after the restore, and `PYTHONDONTWRITEBYTECODE=1`
  with a cleared `__pycache__` removed the stale bytecode. **No fingerprint moves.** The
  conformance suite reports 1642 passed, 142 skipped and 138 xfailed before the change and
  after it, and `tests/foxio_deviations.json` holds 138 keys against those 138 xfailed
  cases. **This branch then took `batch/664-raw-form-and-records` again, because #638
  landed under it**, and the suite reports 1647 passed, 142 skipped and 138 xfailed on
  both sides of that base. The five new cases belong to #638. **The unit suite rises from 5384 passed to 5391 passed**, and 8 skipped and 8
  xfailed hold. `pytest --collect-only` reads 7372 cases against 7365 on the base commit.
  **The rise of seven is the four new cases and three repository-wide checks**, because
  `tests/test_documented_method_count.py`, `tests/test_ruling_vocabulary.py` and
  `tests/test_statistics_thread_term.py` each parametrize over every Python file of
  `tests/`, and each one therefore gains one case for the new file.
- **The FoxIO Rust JA4L values reach the parity module, and the reading names what each
  one settles** (#638). Round
  237. **`SNAPSHOT_METHODS` of `tests/test_foxio_rust_parity.py` named JA4, JA4S and JA4T,
  and the 11 snapshots under `tests/foxio_vectors/rust_expected/` hold 70 JA4L values that
  no case read.** **The omission was an oversight and no ruling made it**, because no comment,
  no issue and no specification section recorded a reason to leave the two fields unread.
  `SNAPSHOT_LATENCY_METHODS` now names `JA4L-C` and `JA4L-S`, and `read_rust_snapshot`
  reads both fields. **The FoxIO Python expected-output file holds a JA4L value on 68 of
  the 70 streams.** `.claude/rules/external-apis.md` gives `python/test/testdata/` the
  decision where both references hold a value, so `tests/test_spec_validation.py` owns
  those 68 and this module compares none of them. **The two the Python file omits belong to
  `https-connect.pcap` stream 0 on port 54723**, which is the unknown-port gap #138 owns,
  and its record holds a JA4H value alone. **`ja4plus` produces `45_64` and `13532_57`
  there, which the FoxIO Rust snapshot holds exactly.** **The comparison therefore reports
  no deviation**, `tests/foxio_deviations.json` holds 138 keys before and after, and the
  conformance suite reports the same xfailed count. **No file under `ja4plus/` changed and
  no fingerprint value moved.** **The wiring repairs a comparison that could not fail
  before.** `test_ja4plus_produces_no_value_the_rust_snapshot_contradicts` reads
  `handshake_cases`, and a JA4L contradiction reached that list nowhere; a mutation of
  `ja4l_c` to `45_65` in the snapshot now fails it. **The value #638 names reaches no
  comparison case, and the new class records why.**
  `tests/foxio_vectors/rust_expected/ja4__insta@chrome-cloudflare-quic-with-secrets.pcapng.snap:29`
  holds `ja4l_s: 9285_56` on stream 0 port 50280, and the FoxIO Python file holds
  `10990_56` on the same stream, so the precedence rule gives that comparison to
  `tests/test_spec_validation.py`. **The maintainer ruled #622 on 2026-08-15 that this
  project declines to converge on JA4L timing**, and the split is two against two:
  FoxIO Python and FoxIO Zeek read 10990, and Wireshark and FoxIO Rust read 9285.
  `test_the_four_readings_of_the_ruled_value_hold_their_committed_forms` names the three
  readings that sit in a machine-readable file, beside the `10990_56_quic` this project
  publishes, so a vector refresh that moves any one of them fails a case rather than
  leaving the ruling stale. **The `Divergence register` gains no row, and #622 owns the row
  that states all four readings.** **The one comment that went stale is repaired**, because
  `TCP_ONLY_CAPTURES` claimed that `gre-erspan-vxlan.pcap` reaches `handshake_cases`
  nowhere, and its snapshot holds `ja4l_c: 953_64` and `ja4l_s: 997_64`; the FoxIO Python
  file holds both, so the claim still holds and the comment now states why.
  **`test_the_stream_measures_d1_and_the_two_forms_differ` reads the two new values as
  well**, so D1 of #215 stays the one divergence of that capture. **A sweep read every
  value-bearing field of the 11 snapshots against the same question, and it reports 8 field
  classes.** `ja4` at 191 values, `ja4s` at 110, `ja4t` at 39 and `ja4x` at 43 each reach a
  case already, `ja4l_c` and `ja4l_s` at 35 each reach one after this round, and two
  classes reach none. **#670 holds the six `ja4h` values of the `http` block and #671 holds
  the two `ja4ssh` values of `ssh2.pcapng` stream 14**, which `read_rust_snapshot` skips
  because it enters the `tls_certs` block alone. **Three mutations prove the new cases
  bite.** A move of the snapshot value to `9285_57` fails the four-readings case, a move of
  `45_64` to `45_65` fails two cases, and a `SNAPSHOT_LATENCY_METHODS` that drops `JA4L-S`
  fails five.
- **JA4H fills the sorted raw form, so the `raw` field carries the `JA4H_r` value** (#600).
  Round
  236. **`ja4plus/fingerprinters/ja4h.py:70` stated that FoxIO publishes no `JA4H_r` key,
  and the per-packet expected-output files publish it.** That claim held for the per-stream
  files under `tests/foxio_vectors/`, which hold 89 `JA4H_ro` values and no `JA4H_r` value.
  It did not hold for `tests/foxio_vectors/wireshark_expected/`, which holds 62 `ja4.ja4h_r`
  values beside 62 `ja4.ja4h_ro` values. `docs/specs/foxio/JA4H.md` recorded the defect as
  D6, and this round repairs it. **The form is
  `<part a>_<header names>_<sorted cookie names>_<sorted cookie pairs>`.** The header names
  hold the wire order in both raw forms, and the cookie order is the one thing that
  separates them. Both cookie lists sort by the cookie name, and the sort is stable, so two
  cookies of one name keep their wire order. **The vectors decide that sort key, and this
  round read them rather than the plan.**
  `tests/foxio_vectors/wireshark_expected/http1-with-cookies.pcapng.json` gives
  `ge11cr04da00_Host,User-Agent,Accept,Accept-Language_tasty_cookie,yummy_cookie_tasty_cookie=strawberry,yummy_cookie=choco`
  for `ja4.ja4h_r` and `yummy_cookie,tasty_cookie` for the cookie names of `ja4.ja4h_ro`, so
  one frame separates the two orders. `ja4plus-go` built the same rule at
  `ja4h.go:539` and `ja4h.go:608`, and the two ports agree.
  **The three fields of that reference value hash to part b, part c and part d.**
  `sha256` of `Host,User-Agent,Accept,Accept-Language` reads `8ddaef5d77af`, of
  `tasty_cookie,yummy_cookie` reads `280f366eaa04`, and of
  `tasty_cookie=strawberry,yummy_cookie=choco` reads `c2fb0fe53442`, which are the last
  three parts of the published `ja4.ja4h` value `ge11cr04da00_8ddaef5d77af_280f366eaa04_c2fb0fe53442`.
  **The sorted raw form is therefore the pre-image of the base value, and it needs no
  arithmetic of its own.** New function `_ja4h_sorted_cookie_strings` builds the two
  strings once, and the base value and the raw form each read it, so no second copy lets
  the two disagree. New function `_ja4h_raw_prefix` builds `<part a>_<header names>_`, which
  both raw forms share. **A request that carries no cookie ends after the header names and
  one underscore**, which is the shape `raw_original_order` already carried.
  `python/ja4h.py:82` appends the two cookie fields only when the request holds a cookie,
  and `wireshark/source/packet-ja4.c:603` writes two trailing underscores.
  `Crank-Git/ja4plus-go#285` holds that reference split, and the maintainer rules it. **This
  round takes the wire-order shape, so one ruling moves both forms.** **This round moves no
  fingerprint value and no `JA4H_ro` value.** A replay of every one of the 38 committed
  captures reads 74 JA4H values before the change and 74 after, and the record of every
  fingerprint and every `raw_original_order` value hashes to
  `149a61f88eaec6eec6ed04ae3671c8f82380ac27740fc7ac7905a094088a7be6` on both sides. **The
  output schema stays at version 1**, because `raw` is a field the schema already publishes
  and JA4H wrote `null` into it. `docs/output-schema.md`, `docs/methods/ja4h.md`,
  `docs/implementation_notes.md` and `docs/specs/foxio/JA4H.md` each record the fill. **The
  conformance suite reads no `JA4H_r` key**, because `tests/conformance_index.py` indexes
  the per-stream files and those publish none. It reports 1642 passed, 142 skipped and 138
  `xfailed` before the change and the same three counts after, and
  `tests/foxio_deviations.json` holds 138 keys on both sides. New file
  `tests/test_ja4h_raw_sorted.py` holds twenty-three cases, and two reversals measured
  them. A cookie order that drops the sort fails seven cases, among them
  `test_the_cookie_vector_produces_the_reference_sorted_raw_value`. A sort applied to
  `raw_original_order` fails four cases, among them
  `tests/test_ja4h_raw.py::test_the_cookie_vector_produces_the_reference_raw_value`.
- **Two JA4D comments name the Wireshark version the pin file records** (#665). Round
  240. **`ja4plus/fingerprinters/ja4d.py:58` and `ja4plus/fingerprinters/ja4d6.py:273`
  each read `at Wireshark 4.4.2, which .claude/rules/external-apis.md pins`**, and each
  now reads `v4.6.0`. #616 moved the Wireshark row of that pin file, and the FoxIO pin
  `27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8` records the newer version. **The `#define`
  each comment quotes stays correct.** `epan/dissectors/packet-dhcp.c:1047` holds
  `#define DHCP_UDP_PORT_RANGE  "67-68,4011"` and `epan/dissectors/packet-dhcpv6.c:396`
  holds `#define UDP_PORT_DHCPV6_RANGE      "546-547"`, and each statement is
  byte-identical at `4.4.2` and at `v4.6.0`. **No port set moves and no fingerprint
  moves.** The change reaches comment lines alone. A filter that drops every comment line
  from `git diff -U0` reads empty, and `ast.dump` of each module, with the docstrings
  stripped, is equal before the change and after it. **The unit suite reports 5358 passed,
  8 skipped and 8 xfailed.** The base reports 5357 passed beside one failure, which is
  `tests/test_round_entry_existence.py::test_the_change_set_of_this_branch_records_a_round`,
  and the round entry of this change set clears it. **The conformance suite reports 1642
  passed, 142 skipped and 138 xfailed, which are the counts of the base.**
  `tests/foxio_deviations.json` holds
  138 keys against 138 xfailed cases. **A sweep of `ja4plus/` read 32 lines that name
  Wireshark, Zeek or the pin file.** The two lines above were false and 30 were clean. **The pin move of #616 stands on `batch/657-tunnel-icmp-citations` and it reaches
  neither `dev` nor this branch**, so batch #676 merges after batch #657 and never before
  it. **One further stale citation reaches three files, and this round records it rather
  than repairs it.** `ja4plus/fingerprinters/ja4l.py:60` names line 95 of the pin file,
  and the sentence it quotes stands at line 123. The same pair of numbers reaches four
  other places: `tests/test_ja4l_quic_marker.py:15`, `docs/specs/foxio/JA4L.md:225`,
  `docs/specs/spec.md:300` and `docs/specs/spec.md:751`.

- **The divergence register records the segment count bound of one TCP stream, and the
  bound keeps a corrected attribution** (#620). Round
  222. **`ja4plus/utils/tcp_stream.py:48` holds `DEFAULT_MAX_STREAM_SEGMENTS = 4096`**, so
  one stream stores 4096 segments at most beside its byte cap of 1048576.
  **FoxIO specifies no resource bound, so rule 1 settles nothing here and no vector decides
  the value.** The bound is a resource rule that this project shipped first, and rule 2
  gives the port that interface. `internal/parser/tcp_stream.go:68` holds
  `DefaultMaxSegments = 4096`, and `Crank-Git/ja4plus-go#596` adopted the value on
  2026-08-14. **The comment above the constant carried a wrong attribution, and this round
  measured the corpus again.** The earlier comment gave both the 1336 reading and the 788
  reading to `http2-with-cookies.pcapng`. A replay of every capture of
  `tests/foxio_vectors/` through `TCPStreamReassembler` reads 1336 as the largest count
  without a byte cap, in `http2-with-cookies.pcapng` on the connection
  `142.250.187.206:443->192.168.2.200:58847`. **It reads 788 as the largest count under the
  byte cap of 1048576, in `ssh-scp-1050.pcap` on the connection
  `192.168.1.197:22->192.168.1.169:49237`, which carries port 22.**
  `http2-with-cookies.pcapng` reads 757 under that byte cap, so the 788 belongs to an SSH
  stream. **Two readings measured that count, and they agree.** One replays the
  reassembler, and the other counts each distinct pair of a sequence number and a length
  with no reassembler at all. `internal/parser/tcp_stream.go:62-65` asked this project to
  read the attribution again, and the port measures its own 788 on the same connection.
  **The reassembler holds a byte cap, so 788 is the reading that binds, and 4096 sits above
  five times it.** Against the 1336 reading 4096 sits above three times it, which is the
  margin the earlier comment claimed. **This round moves no fingerprint value.** No stream
  of the 38 captures reaches 4096, and the round changes no executable line of `ja4plus`.
  New file `tests/test_tcp_segment_bound_ruling.py` holds twenty-three cases, and this
  round reversed the two lines it documents. A restore of the earlier comment fails three
  cases, and a bound of 3072 fails three cases. Each reversal restored the line with
  `git checkout`, and the file then read twenty-three passed.
- **The divergence register records the rule that reads the JA4D domain character from a
  name** (#615). Round
  221. **`ja4plus/fingerprinters/ja4d.py:165` reads
  `has_fqdn = has_fqdn or len(opt_data) > _DHCP_FQDN_NAME_OFFSET`**, and
  `ja4plus/fingerprinters/ja4d.py:64` holds `_DHCP_FQDN_NAME_OFFSET = 3`. An option 81 of
  three bytes or fewer therefore gives `n`, and an option 81 of four bytes or more gives
  `d`. **Two FoxIO implementations split on that rule, and rule 1 settles neither.**
  `wireshark/source/packet-ja4.c:1521` tests the field `dhcp.fqdn.name` and
  `wireshark/source/packet-ja4.c:1522` then writes `ja4d_data.fqdn = 'd'`, so the name
  decides the character. `zeek/ja4d/main.zeek:73` tests `options?$client_fqdn` and
  `zeek/ja4d/main.zeek:74` returns `"d"`, so the presence of the option decides it.
  **The image outranks both implementations, and its caption sides with the dissector.**
  The caption of subfield 4 reads `Has a Domain name (d) or No domain (n)`, which names
  the domain name and never the option. R7 of `docs/specs/foxio/JA4D.md` already recorded
  that split, and the register held no row for it. **This round read both cited lines at
  the pinned commit `27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8`, and it moved no
  citation.** It also read `Crank-Git/ja4plus-go#371` at the port tracker, which carries
  the maintainer ruling of 2026-08-14 and built the Go half. **This round measured the
  corpus, and the register row states the measurement.** The 38 captures of
  `tests/foxio_vectors/` hold 4 DHCPv4 messages and 0 occurrences of option 81, and
  `tests/foxio_vectors/dhcp.pcapng` holds all four messages. A replay under the presence
  reading therefore moves 0 of the 4 JA4D values, and it moves no entry of
  `tests/foxio_deviations.json`. **This round changes no line of `ja4plus`.** New file
  `tests/test_ja4d_fqdn_name_ruling.py` holds fifteen cases, and a presence test at
  `ja4plus/fingerprinters/ja4d.py:165` fails two of them.
- **The divergence register records the rule that reads a JA4TS delay in whole
  seconds** (#602). Round
  220. **`ja4plus/fingerprinters/ja4ts.py:63` reads
  `int(math.copysign(math.floor(abs(delay) + 0.5), delay))`**, so each delay rounds to the
  nearest second, half away from zero. `_delay_seconds` at
  `ja4plus/fingerprinters/ja4ts.py:43` holds the rule, part e reads it at `:76`, and the
  RST suffix reads it at `:189`. **Two FoxIO implementations split on that rounding, and
  rule 1 settles neither.** `timediff` at `wireshark/source/packet-ja4.c:274` calls the C
  `round` at `wireshark/source/packet-ja4.c:277`, and part e reads `timediff` at
  `wireshark/source/packet-ja4.c:687` and the RST delay reads it at
  `wireshark/source/packet-ja4.c:694`. `zeek/ja4t/main.zeek:180` divides an integer count
  of microseconds and truncates, and `zeek/ja4t/main.zeek:233` truncates the RST delay the
  same way. **The deleted `technical_details/JA4T.md` states this rule in prose**, so
  the prose and the dissector agree and this project follows them. R12 rule 2 of
  `docs/specs/foxio/JA4T.md` already stated that reading, and the register held no row for
  it. **This round read all six lines at the pinned commit `27f0cbf9`, and it moved one
  citation by three lines.** The issue body cites `wireshark/source/packet-ja4.c:684` for
  the part e delay, and that line holds the guard
  `if ((conn != NULL) && (conn->syn_ack_count > 1))` above it. **The self-review moved one
  issue citation as well.** The issue body names `Crank-Git/ja4plus-go#126` for the
  ruling, and `Crank-Git/ja4plus-go#56` carries the comment
  `## Ruling: the part e delay rounds to the nearest second. The maintainer ruled on 2026-08-13.`
  #126 rules on the SYN and the RST that JA4T reads, which is the ruling the row of #603
  cites. **This round measured the
  corpus, and the register row states the measurement.** The 38 captures of
  `tests/foxio_vectors/` produce 54 JA4TS values, 1 of them carries part e, and its one
  delay is 0.0058 seconds. `ssh2.pcapng` therefore gives `64240_2-1-1-4-1-3_1460_7_0`
  under each reading, so no vector separates them and a replay under the truncation moves
  0 of the 54 values. **This round changes no line of `ja4plus`.** New file
  `tests/test_ja4ts_delay_rounding_ruling.py` holds fourteen cases, and a truncation of
  `ja4plus/fingerprinters/ja4ts.py:63` fails six of them.
- **The divergence register records the JA4T SYN selection** (#603). Round
  219. **`ja4plus/fingerprinters/ja4t.py:159` reads
  `if not (tcp.flags & TCP_SYN_FLAG) or (tcp.flags & TCP_ACK_FLAG)`**, and `:20-21` hold
  `TCP_SYN_FLAG = 0x02` and `TCP_ACK_FLAG = 0x10`. That line is a bit test, so a SYN whose
  flag byte is `0xC2` produces a JA4T value and a SYN-ACK produces none. **Three FoxIO
  references split on that selection, and rule 1 settles none of them.**
  `rust/ja4/src/tcp.rs:146` tests the same two bits, and its own test asserts
  `is_initial_syn(0xC2)` at `rust/ja4/src/tcp.rs:154`. `zeek/ja4t/main.zeek:126` requires
  `rph$tcp$flags != TH_SYN` to be false, and `wireshark/source/packet-ja4.c:1266` requires
  `tcp_flags == 0x02`. `JA4T.png` states no flag rule, so the image settles nothing.
  **This round read all four lines at the pinned commit `27f0cbf9`, and it moved two
  citations by one line.** R29 of `docs/specs/foxio/JA4T.md` in `Crank-Git/ja4plus-go`
  cites `rust/ja4/src/tcp.rs:153`, which holds the comment above the assertion, and R10 of
  the same page here cites `wireshark/source/packet-ja4.c:1265`, which holds the comment
  above the test. **The two stale citations stay where they are**, because #603 writes one
  register row and edits no other page. **The
  reference count is two against one, and this project follows the one.** The maintainer
  ruled that selection on 2026-08-13 under `Crank-Git/ja4plus-go#126`, and the port holds
  the same bit test at `ja4t.go`. **This round measured the corpus, and the register row
  states the measurement.** The vector corpus holds 87 SYN packets that carry no ACK, and
  2 of them carry the flag byte `0xC2`. `gre-sample.pcap` gives `5744_2-4-8-1-3_1436_00`
  on the connection at port 40264, and `macos_tcp_flags.pcap` gives
  `65535_2-1-3-1-1-8-4-0-0_1460_6` on the connection at port 61311. **No FoxIO reference
  file holds a JA4T value for either capture**, so this reading costs zero unmatched cases
  and it moves no entry of `tests/foxio_deviations.json`. **This round changes no line of
  `ja4plus`.** New file `tests/test_ja4t_syn_selection_ruling.py` holds ten cases: four
  read the register row and six read the code. **A reversal to the equality test fails
  three of them**, measured by an edit of line 159 to `if int(tcp.flags) != TCP_SYN_FLAG:`
  and a restore of the file afterwards.
- **`--types` accepts the token `ja4ls`, which selects the JA4LS values alone** (#605).
  Round
  226. **`VALID_TYPES` of `ja4plus/cli.py` moves from ten tokens to eleven**, and `ja4ls`
  joins the list after `ja4l`. **`--types ja4l` keeps selecting both latency values**, so
  no caller of version 1.1.1 sees a change and this round adds a filter rather than
  narrowing one. **The filter reads the value prefix and never the result type.**
  `ja4plus/processor.py` sets the type from `_SPEC`, so `JA4LFingerprinter` reports the
  type `ja4l` for both methods and a filter keyed on the type cannot tell them apart. The
  new `_selecting_token` of `ja4plus/cli.py` therefore tests
  `fingerprint.startswith("JA4L-S=")`, which `ja4plus/fingerprinters/ja4l.py:446` writes.
  **It reads `ja4l` before `ja4ls`**, so a JA4LS value that both tokens select reports at
  the position of `ja4l`, and a run that names no `--types` option keeps the output order
  of version 1.1.1. **Parity rule 2 decided the token**, because FoxIO specifies no
  command-line interface and the Go port shipped one on 2026-08-13 under its issue #61.
  `cmd/ja4plus/types.go:22` of `Crank-Git/ja4plus-go` holds the token, `:34` holds the
  same `JA4L-S=` prefix constant, and `admitsResult` at `:85-86` returns
  `filter["ja4l"] || filter["ja4ls"]`. **The port therefore keeps `ja4l` at both values
  too**, so the token is additive in both implementations and neither command line breaks.
  **The two token lists still order the methods differently**, because the port lists
  `ja4t` and `ja4ts` before `ja4l` where this project lists `ja4l` first, and this round
  moves no existing token. **Eight cases came first and five of the eight failed.** The
  three that passed are the guards this change must not break. `ja4l` selects both values,
  a default run selects every method, and `_parse_types` declines an unknown token.
  `tests/test_cli_types_ja4ls.py` holds eleven cases, and three of them run the committed
  capture `tests/foxio_vectors/https-connect.pcap` through `main` and read the JSON lines.
  **No fingerprint moves**, because this round changes selection and never production. The
  unit suite reports 4740 passed, 8 skipped and 8 xfailed at commit `93a540d`, which is
  this branch before it took the integration branch again. **It reports 5235 passed on the
  merged result**, because #628 landed 490 fuzz cases between the two runs. The
  conformance suite reports 1642
  passed, 143 skipped and 137 xfailed on both runs, against the 137 keys of
  `tests/foxio_deviations.json`. **One case of `tests/test_method_pages.py` needed a
  repair, and the repair is the finding of this round.**
  `test_the_example_of_each_method_page_comes_from_the_capture_it_names` compared the
  `--types` token of a method page against the `type` value of each result. **A token is
  no longer a `type` value**, so `ja4ls` matched nothing and the case failed on
  `tests/foxio_vectors/https-connect.pcap emitted no ja4ls fingerprint`. That case now
  reads `_selecting_token`, so the token of a page means what it means on the command
  line. **Six documents state the count, and each one moves from ten tokens to eleven.**
  `docs/methods/ja4ls.md` states `ja4ls` as its token, `docs/methods/ja4l.md`,
  `docs/methods/index.md`, `docs/output-schema.md`, `docs/api_reference.md` and
  `README.md` each state the pair. **The `type` field still holds one of ten values**, and
  the row of `docs/specs/spec.md` and the docstring of `ja4plus/types.py` now separate that
  count from the eleven tokens `--types` accepts. **The `## Terms` table gains the term
  `types token`.** `ja4ls` is a value `--types` accepts and it is no method name, and the
  `method name` row barred the word `token` as a synonym of itself. Recorded by #605.
- **The malformed-input suite holds a fuzz target for the ServerHello reader** (#628).
  Round
  225. **`tests/fuzz/` named no ServerHello entry point**, and a grep for `server_hello`
  across its five case files returned nothing. #617 records that a fuzz target found the
  identical defect of the Go library in 1.14 seconds, and that this project found its own
  half by reading the port. **A read is not a standing proof**, so this round writes the
  proof rather than repeats the read. `tests/fuzz/test_server_hello_extensions.py` holds
  490 cases and it runs in 0.16 seconds. **The target measures the class of defect and not
  the one instance**: a record declares one length in an extension header, and it supplies
  another count of bytes. The corpus holds five parts. A grid of 240 records stands over
  six extension types, eight declared lengths and five supplied counts. 512 records carry
  a random extension block, and 512 draws carry random bytes. A byte-flip sweep turns each
  of three bit groups over each of the 55 bytes of a well-formed record. The two seeds of
  #617 stand beside them: the 53-byte record, and the 64-byte input the Go fuzzer wrote.
  **Each part drives `_parse_server_hello`, and the grid drives `parse_tls_handshake` as
  well**, because #617 records that the exception reached the caller of the library.
  **Every case states what the reader produced**, because `tests/fuzz/README.md` records
  that a case which asserts "no exception" passes where no parser runs. **The target
  discriminates, and this round measured that.** A reversal of the `4497e9f` guard at
  `ja4plus/utils/tls_utils.py:282`, back to `if ext_len >= 2:`, reads 27 failed and 463
  passed, and the seed case of the 53-byte record reports
  `IndexError: index out of range` at `ja4plus/utils/tls_utils.py:283`. The restored file
  reads 490 passed. **The suite imports no new tool.** The five existing files of
  `tests/fuzz/` each draw from `random.Random` under a fixed seed, and this file follows
  that shape, so the case count is fixed and the `fuzz` job stays predictable. **This
  round edits no file under `ja4plus/`**, so no fingerprint moves.
- **The JA4 and JA4S QUIC branches read the innermost UDP layer of a packet** (#594).
  Round
  223. **`ja4plus/fingerprinters/ja4.py:422` and `ja4plus/fingerprinters/ja4s.py:83` each
  read `udp = packet.getlayer(UDP)`.** `Packet.getlayer` takes the layer count as its
  second parameter `nb`, which defaults to 1, so it returns the first layer of the class
  counting from the outside, and on a tunneled packet that layer is the UDP header of the
  tunnel. **#594 names that parameter `nth`, and the installed scapy names it `nb`.**
  `scapy/packet.py:1317-1327` at scapy 2.7.0 holds the signature and the docstring `Return
  the nb^th layer that is an instance of cls, matching flt values.`, and this round writes
  the measured name. Both branches then passed the tunnel header
  bytes to the QUIC decoder, which produced no value, and the port pair of any result named
  the tunnel. **Both branches now read `innermost_layer(packet, (UDP,))`**, which
  `ja4plus/utils/tunnels.py:50` publishes for this purpose and which
  `ja4plus/utils/packet_utils.py:107` already reads for the reported port pair. **No
  committed fingerprint moves.** A replay of the 38 captures of `tests/foxio_vectors/`
  produced 219 JA4 values and 126 JA4S values before the change and after it, and the
  SHA-256 of the whole record read
  `9dc6aee6a2ae9d8aae274a70e5e847e2bd0851a03de4b8643197b730bd5c4519` on both runs. That
  set holds `gre-sample.pcap`, `gre-erspan-vxlan.pcap` and `tcpdump-geneve.pcap`, which are
  the three tunneled captures, and none of the three carries QUIC. **No capture of the
  FoxIO corpus carries QUIC inside a tunnel**, so no vector separates the two behaviours
  and the proving case is constructed. `tests/test_quic_tunnel_inner_udp.py` builds one
  QUIC handshake inside a VXLAN tunnel, and it compares each value against the untunneled
  packet that carries the same QUIC bytes. **The four tunneled cases failed against
  `getlayer` and they pass against `innermost_layer`**, and the untunneled control of each
  pair passed in both runs, so two absent values pass no case. **The JA4 case splits the
  ClientHello across two datagrams**, because a ClientHello that one datagram carries
  reaches `extract_tls_info`, which reads the innermost `Raw` layer and finds the QUIC
  bytes whatever the tunnel does. `_try_quic_multi_packet` is the branch this change moves.
  **The connection key keeps its form**, which is the outer address pair with the inner
  port pair. #242 decided that form and this round moves the port half alone. **The change
  adds no unbounded walk.** `innermost_layer` reads the layer chain scapy already built,
  which `getlayer` reads too, and it holds no state across packets. **The port reached this
  reading first.** `ja4.go:104` and `ja4s.go:103` of `Crank-Git/ja4plus-go` each call
  `parser.GetUDPLayer`, which `internal/parser/packet.go:96` documents as the UDP layer of
  the innermost packet. Issue #170 of that repository made the change and pull request #188
  holds its constructed test.
- **JA4TS publishes the stored four-part value on a reset of a one-SYN-ACK connection**
  (#609). Round
  224. **The maintainer ruled the question on 2026-08-14, at `Crank-Git/ja4plus-go#484`,
  and `Crank-Git/ja4plus-go#495` landed the port half.** `SynAckTracker.reset_value` of
  `ja4plus/fingerprinters/ja4ts.py` returned None until the connection held two SYN-ACK
  times, so a reset of a connection the server answered once produced no value at all.
  **The dissector writes the four parts outside the delay guard.**
  `wireshark/source/packet-ja4.c:1599-1608` copies the window size, the maximum segment
  size, the window scale and the option list from the stored connection, and
  `wireshark/source/packet-ja4.c:684` guards the delay list and the reset letter on
  `conn->syn_ack_count > 1`. **The delay list and the reset letter stay behind that
  guard**, so a connection that holds two SYN-ACK times keeps the five-part value it
  produced before, and `MAX_SYN_ACK_DELAYS` holds without a change. **Four cases came
  first and all four failed against the committed reader**, reading
  `AttributeError: 'NoneType' object has no attribute 'split'` from
  `test_that_value_carries_no_delay_and_no_reset_letter` and
  `AssertionError: None != '65535_2-1-3-1-1-4_65495_8'` from
  `test_a_reset_on_a_connection_the_server_answered_once_produces_the_stored_parts`.
  **A replay of the 38 committed captures produces 777 values before and 781 after, and
  no value of the 777 moved.** All 4 new values are JA4TS values. `ssh2.pcapng` frame 849
  and frame 850 each write `42600_2-1-1-4-1-3_1300_9`, `browsers-x509.pcapng` frame 174
  writes `64400_2-1-3-4-0-0_1400_2`, and `browsers-x509.pcapng` frame 119 writes
  `64240_2-1-3-4-0-0_1460_2`. **The register falls from 140 keys to 137**, against 137
  `xfailed` cases, so the invariant holds at the new number. The three keys it loses are
  `ssh2.pcapng/5:57368/JA4TS.2`, `ssh2.pcapng/5:57368/JA4TS.3` and
  `browsers-x509.pcapng/2:54603/JA4TS.2`, and each one now compares as a pass. **The
  three keys it keeps carry a client RST, and their cause changes.** The dissector keys
  the connection by the stream at `wireshark/source/packet-ja4.c:1600`, and
  `_connection_key` keys it by the server endpoint, so a client RST reaches no stored
  connection. `Crank-Git/ja4plus-go#502` holds that question. **Frame 119 of
  `browsers-x509.pcapng` opens one divergence that no register row reaches**, because it
  is a server RST that carries ACK and `wireshark/source/packet-ja4.c:1296` tests the flag
  byte for equality. #246 adopted the Zeek reading at `zeek/ja4t/main.zeek:167`, which
  tests the RST bit alone, so `ja4plus` publishes a value there.
  `TestTheAckResetDivergence` of `tests/test_foxio_wireshark_ja4ts.py` holds that
  divergence as a comparison that runs, and `Crank-Git/ja4plus-go#503` holds the
  consequence. **The conformance suite reports 1635 passed, 143 skipped and 140 xfailed
  before this round, and 1642 passed, 143 skipped and 137 xfailed after it.** The Wireshark
  comparison moves from 52 matches and 6 register rows to 55 and 3.
  `docs/specs/foxio/JA4T.md` states the rule as R13, and the `Divergence register` of
  `docs/specs/spec.md` names `Crank-Git/ja4plus-go#484` as the reversal path. **This round
  changes no rounding line**, and #602 owns the rounding of part e.
- **JA4H reads a request path that holds a space, and an empty header list hashes**
  (#612). Round
  231. **The two rules land together, and neither one closes a comparison alone.**
  **Rule 1 repairs `REQUEST_LINE_PATTERN` of `ja4plus/utils/http_utils.py:31` to `:34`.**
  The path group read `(\S+)`, which matches no path that holds a space, so frame 4 of
  `gre-erspan-vxlan.pcap` reached no JA4H value. That frame holds
  `GET /Hello Arkime HTTP/1.0`, the group read `/Hello`, and the match then needed the
  version token where the line holds `Arkime`. **The repaired pattern holds four
  readings**, and the Go half `Crank-Git/ja4plus-go#527` landed the same three that FoxIO
  leaves open. Each separator reads `[ \t]+` and never `\s`, because `\s` matches a line
  feed and the payload `SSH-2.0-OpenSSH_9.6\r\n/a HTTP/1.1\r\n` then reached a request
  line that no line holds. The path group reads `[^\r\n]` and never any character,
  because `.` matches a bare carriage return and the path of `GET /a\rFAKE HTTP/1.1`
  would then hold two lines. The group is lazy, so a first line that holds two version
  tokens reaches the earlier one. **The fourth rule is this project's own, and the
  self-review found it after the first three had shipped to a branch.** The path group
  reads neither a space nor a horizontal tab as its first character or as its last one.
  **Rules 1 to 3 alone leave a payload that costs the square of its line length**, because
  the lazy path body accepts a space and the greedy separator after it accepts a space
  too. A run of spaces then admits one split for each space, and a version token that the
  line almost holds makes the match retry every one of them. `GET a` plus 32000 spaces
  plus `HTTPX` cost **3017.9 milliseconds** under a path group of `[^ \t\r\n][^\r\n]*?`
  and **0.630 milliseconds** under rule 4, and a mixed run of spaces and tabs cost
  3320.0 milliseconds against 0.593 milliseconds. **`is_http_request` reads 8192 bytes of
  every TCP payload**, so one packet paid about 200 milliseconds of processor time under
  the form rule 4 replaces. A path that ends with a character other than a space admits
  one split for each such character, each split reads the run after it once, and the cost
  is the line length. **Rule 4 moves no match**, because the greedy separator already
  consumes every space of a run, so no match ever ended the path on a space, and a
  differential run over 400000 random request lines reported no disagreement between the
  two forms. **The Go half needs no rule 4**, because `regexp` of Go runs a finite
  automaton and it backtracks nowhere, and an atomic group needs Python 3.11 while
  `pyproject.toml` reads `requires-python = ">=3.10"`. **One further difference follows
  from rule 1, and no vector reaches it.** Python `\s` matches the vertical tab and the
  form feed and `[ \t]` matches neither, so those two bytes separate no field now and the
  path group reads each one as an ordinary character. RFC 9112 names the space and it
  names neither byte. **The port keeps its own version token**
  `HTTP/(?:\d+\.\d+|[23])` with the lookahead, which #35 records, and the Go half holds
  `HTTP/\d+\.\d+`. **Rule 2 removes the zero sentinel from part b of JA4H.**
  `ja4plus/fingerprinters/ja4h.py:479` to `:481` wrote `000000000000` where the joined
  header names were empty, and part b now reads
  `hashlib.sha256(headers_str.encode()).hexdigest()[:12]` with no guard, so an empty
  header list reads `e3b0c44298fc`. **The maintainer ruled on 2026-08-14, and the
  deciding fact is a rank 1 image rule.** R12 of `docs/specs/foxio/JA4H.md` transcribes
  `Truncated SHA256 hash of Headers, in the order they appear` and it names no sentinel,
  and R17 confines the sentinel to part c and part d. The four FoxIO references split two
  against two, and R19 of that page now holds the ruling and quotes the superseded
  wording rather than rewrite it. **#619 landed the identical ruling on JA4X on
  2026-08-14**, and `Crank-Git/ja4plus-go#527` holds the Go half of this one. **The two
  rules close one comparison of the shared FoxIO vector set.** Frame 4 of
  `gre-erspan-vxlan.pcap` now reads
  `ge10nn000000_e3b0c44298fc_000000000000_000000000000`, which is the value
  `tests/foxio_vectors/wireshark_expected/gre-erspan-vxlan.pcap.json` holds. **Rule 1
  alone produces `ge10nn000000_000000000000_000000000000_000000000000` against that
  value**, which is the measurement the Go half reported and this round reproduced.
  **A replay of the 38 committed captures produces 73 JA4H values before the change and
  74 after**, and the one new value is that frame. Every other JA4H value is unchanged,
  capture by capture and frame by frame. **New file
  `tests/test_ja4h_request_line_and_empty_header_list.py` holds eleven cases, and six of
  the first eight failed on the base commit `07d906d`.** Five reversals measure the rules
  apart. Rule 1 alone fails 3, rule 2 alone fails 3, the base fails 5, the lazy group
  `(.+?)` fails the carriage-return case and one timing case, and a path group that ends
  on a space fails the two timing cases and runs the file in 6.87 seconds against 0.29. **The conformance
  suite moves one skip to one xfail.** It reports 1635 passed, 143 skipped and 140 xfailed
  before the change, and 1635 passed, 142 skipped and 141 xfailed after it. The new key
  is `gre-erspan-vxlan.pcap/JA4H`, and `tests/foxio_deviations.json` holds 141 keys
  against 141 xfailed cases. **The FoxIO Python expected-output file names no JA4H key on
  that capture**, so the value this project produces has nothing there to compare
  against, and the FoxIO Wireshark dissector holds it exactly. The Go half predicted that
  result and measured three of them. `## The marker rule` of `tests/foxio_deviations.py`
  and the precedence-exception sentence of `.claude/rules/external-apis.md` each move
  their denominator from 140 to 141.

- **The JA4L request completeness gate reads the header block terminator of
  `ja4plus/utils/http_utils.py`** (#630). Round
  230. **`ja4plus/fingerprinters/ja4l.py:402-403` held a second copy of the terminator
  rule**, as `return b"\r\n\r\n" in payload or b"\n\n" in payload` inside
  `_holds_a_complete_http_request`. That pair called no reader of `http_utils`, so #614
  moved the rule in one file and left the copy in the other. **The pair declined the
  terminator `\n\r\n`.** The reference routes a packet that holds a whole HTTP request to
  a cache that holds no measurement point, so such a packet completes no client value. A
  request whose header block ends `\n\r\n` therefore moved the JA4L client measurement
  point, where a request with any other terminator moved it nowhere. `_holds_a_complete_http_request`
  now calls `header_block_end`, and one reader answers the question for every caller.
  **The deciding source is the Wireshark HTTP dissector and not #614**, because the gate
  answers which cache the reference gives the packet: `epan/tvbuff.c:4203` of Wireshark
  v4.6.0 compiles the line-end pattern with `ws_mempbrk_compile(&pbrk_crlf, "\r\n")`, so a
  bare line feed ends a line, and `epan/req_resp_hdrs.c:143` leaves the header loop on the
  first line of length 0. **The separating packet is built, because no FoxIO capture holds
  a mixed line ending.** Three packets carry a SYN at 0.000 seconds, a SYN-ACK at 0.001
  seconds and a request at 0.051 seconds, and that request holds the head
  `GET / HTTP/1.1\r\nHost: example.com`, the terminator `\n\r\n` and the body `BODY`. It
  read `JA4L-C=25000_128` on the base commit and it reads no client value here, which
  agrees with the `JA4L-C=25000_64` the Go half measured on its own packet. New file
  `tests/test_ja4l_header_block_terminator.py` holds seven cases, and five of them failed
  on the base commit `727a10f`. **No conformance value moves**, because no FoxIO vector
  carries a mixed line ending: the conformance suite reports 1635 passed, 143 skipped and
  140 xfailed before the change and the same three counts after it, and
  `tests/foxio_deviations.json` holds 140 keys. **The unit suite reports 4734 passed, 8
  skipped and 8 xfailed**, and `pytest --collect-only` reads 6668 cases against 6659 on
  the base commit. `Crank-Git/ja4plus-go#685` holds the Go half.

- **The HTTP header block terminator matches either line ending** (#614). Round
  227. **`ja4plus/utils/http_utils.py:43` held the two literals `\r\n\r\n` and `\n\n`.** The
  maintainer ruled on 2026-08-14, on `Crank-Git/ja4plus-go#298`, that the terminator is one
  line ending followed by another line ending, and `LINE_ENDING_PATTERN` already states
  that a line ending is the two bytes `\r\n` or one line feed. `HEADER_BLOCK_TERMINATOR_PATTERN`
  now holds `(?:\r\n|\n)(?:\r\n|\n)`, and `header_block_end` returns the end of the first
  match. **A measurement on the base commit read all four terminators against the head
  `GET / HTTP/1.1\r\nHost: example.com`, which is 33 bytes.** `\r\n\r\n` read 37, `\n\n`
  read 35, `\r\n\n` read 36, and every one of those three is the offset past the whole
  terminator. **`\n\r\n` read None, where 36 is the offset past it**, so a header block
  that ends that way reached no JA4H value at all. **A second reading measured a body that
  holds a later `\r\n\r\n`**: the bytes `GET / HTTP/1.1\r\nHost: example.com\n\r\nBODY\r\n\r\n`
  read 44, where 36 ends the first terminator, so the reader reported the end of a
  terminator inside the body. **The issue states that `\r\n\n` matched one byte early, and
  the measurement above agrees with the reading that the end offset stayed right.** The
  `\n\n` literal matches the last two bytes of `\r\n\n`, which starts one byte into the
  terminator, and that match ends where the whole terminator ends.
  `tests/test_http_header_block_terminator.py` holds all four terminators, the body case,
  the bytes that hold no terminator, and one JA4H request that ends `\n\r\n`. Three of its
  seven cases failed on the base commit. **No conformance value moves**, because no FoxIO
  vector carries a mixed line ending: the conformance suite reports 1635 passed, 143
  skipped and 140 xfailed before the change and the same three counts after it, and
  `tests/foxio_deviations.json` holds 140 keys. **The second copy of this check, at
  `ja4plus/fingerprinters/ja4l.py:402-403`, stays as it is**, and #630 adopts this reader.
- **JA4X hashes an empty object identifier list** (#619). Round
  228. **`ja4plus/fingerprinters/ja4x.py:72` to `:78` substituted the zero sentinel
  `000000000000` for each of the three parts whose joined list was empty.** The maintainer
  ruled on 2026-08-14 that an empty list hashes, so each part now reads
  `hashlib.sha256(part.encode()).hexdigest()[:12]` with no guard, and an empty part reads
  `e3b0c44298fc`. **The deciding fact is a rank 1 image rule.** The JA4H image states
  `Truncated SHA256 hash of Headers, in the order they appear` for the hashed part and it
  names no sentinel there, which R12 of `docs/specs/foxio/JA4H.md` transcribes, and R17 of
  that page confines the zero sentinel to part c and part d of JA4H. No rule of the JA4X
  image gives a sentinel to any part. **The ruling reverses the ruling of 2026-08-08 that
  #228 recorded**, and R8 of `docs/specs/foxio/JA4X.md` now quotes the superseded wording
  rather than rewrite it. **`Crank-Git/ja4plus-go#582` is the other half**, and it writes
  `parser.TruncatedHashNoSentinel` into each of the three parts at `ja4x.go:490` to `:492`,
  so both ports produce `e3b0c44298fc` for an empty part. **Nine cases came first and six of
  them failed against the committed guard**, among them
  `test_an_empty_extension_list_hashes`, which read
  `AssertionError: assert '000000000000' == 'e3b0c44298fc'`. All nine pass against the
  hashed form. **No committed capture reaches the empty list, so the change moves no
  fingerprint.** A replay of the 38 captures of `tests/foxio_vectors/` produces 60 JA4X
  values before the change and 60 after, and the two records are byte identical at SHA-256
  `07ee974800c623f79026695f37f3c9be380343e3cf394d0cf6266c52d427292f`. **The change removes
  one relation defect beside the form.** `generate_ja4x_raw` writes an empty part for an
  empty list, and the earlier form wrote a sentinel that hashes nothing into the same
  position, so the raw form was not the preimage of the fingerprint on such a part.
  `test_the_hashed_form_is_the_hash_of_each_part_of_the_raw_form` holds the repaired
  relation. **`hash12` of `tests/test_foxio_rust_parity.py` keeps the sentinel**, because
  that reader models the FoxIO Rust snapshot and the Rust implementation writes it. No
  local snapshot holds an empty part, so the two forms meet no case there. **This round
  rules nothing on JA4H**, and `Crank-Git/ja4plus#612` carries that half.
  `tests/test_ja4x_empty_ext.py`, `tests/test_comprehensive.py`, `tests/test_edge_cases.py`
  and `tests/test_ja4x_deep.py` hold the moved cases.

- **`JA4SSHFingerprinter` publishes `close_connection_window`, which emits the window one
  connection holds open and then removes that connection** (#598). Round
  229. **`cleanup_connection` removes a connection and it emits nothing**, so a caller that
  evicts a connection loses the window that connection holds open. `_close_window` does
  the whole job for one connection, and its leading underscore keeps every caller away
  from it. `close_open_windows` reaches every connection at once, and it serves no single
  connection that just ended. **A long-running monitor is the caller that evicts**, and
  the reference publishes the final window at that moment: `rust/ja4/src/ssh.rs:45-55` and
  `zeek/ja4ssh/main.zeek:160-164` both emit at teardown. **The maintainer ruled the method
  on `Crank-Git/ja4plus-go` issue #216, on 2026-08-12**, and parity rule 2 gives the
  interface to the side that names it first. `Crank-Git/ja4plus-go` pull request #263
  shipped `CloseConnectionWindow(srcIP string, srcPort uint16, dstIP string, dstPort
  uint16, proto string)`, so this round adopts that parameter order under the Python name
  `close_connection_window(src_ip, src_port, dst_ip, dst_port, proto)`. **The method names
  the connection by the same key `cleanup_connection` accepts**, so a caller names the two
  endpoints in either order, and the method removes the handshake entry of the pair before
  it reads the state table. **It returns an empty list for a connection the state table
  does not hold, and an empty list for a window that holds no SSH packet**, because #97
  declines a fingerprint of an empty window. It removes the connection in both cases, so a
  second call returns an empty list. **The method takes the lock for the whole call**, as
  every other public method of the fingerprinter does. **`cleanup_connection` keeps its
  signature and its behaviour**, so a caller that only reclaims memory receives no
  fingerprint it did not ask for. **Nine cases came first and all nine failed**:
  `AttributeError: 'JA4SSHFingerprinter' object has no attribute
  'close_connection_window'`. **No FoxIO vector separates the two answers**, because the
  conformance suite reads each capture to its end and calls no eviction, so
  `tests/test_ja4ssh_close_connection_window.py` is the record of the ruling. **No
  fingerprint moves**, and the conformance suite reports the same counts before this round
  and after it. `docs/api_reference.md` gains the section `When to call
  close_connection_window`.
- **The ServerHello reader bounds the `supported_versions` read on the bytes the record
  holds** (#617). Round
  218. **`ja4plus/utils/tls_utils.py:278` tested `ext_len`, which is the length the packet
  declares, and line 279 indexed `raw_data` at `ext_data_start` and `ext_data_start + 1`.** Line 265 already computes
  `ext_data_end = min(ext_data_start + ext_len, len(raw_data))`, so the clamp stood beside
  the branch and the branch read past it. **A record that declares two bytes of
  `supported_versions` and supplies none made the test true and raised `IndexError`**, and
  neither `_parse_server_hello` nor its caller at `ja4plus/utils/tls_utils.py:101` holds a
  `try` or an `except`. The exception therefore reached the caller of the library, against
  the rule of `CLAUDE.md` that a parser which cannot read a packet returns nothing and does
  not raise. **The branch now reads `ext_data_end - ext_data_start >= 2`**, which is the
  reading `Crank-Git/ja4plus-go#556` took on 2026-08-14, and no other line of the loop
  moves. **Five cases came first and two of them failed against the committed reader**:
  `test_the_reader_returns_a_value_on_an_extension_that_declares_two_bytes_and_supplies_none`
  built the 53-byte record of #617 and read
  `IndexError: index out of range` at `ja4plus/utils/tls_utils.py:279`, and
  `test_the_reader_returns_a_value_on_an_extension_that_supplies_one_byte_of_two` read the
  same failure over a declared length of two and one supplied byte. **#617 predicted a
  third failure and this round measured a pass**, so the entry records the prediction
  rather than the plan. The 64-byte input the Go fuzzer wrote reaches
  `_parse_server_hello` with a last extension that declares 12336 bytes over two present
  bytes, and the clamp and the declared length both admit that read.
  `test_the_reader_returns_a_value_on_the_input_the_go_fuzzer_wrote` therefore states the
  exact value the reader produces, `[12336]`, so it proves that the repair moves nothing on
  that input. `test_the_record_walk_returns_nothing_on_the_input_the_go_fuzzer_wrote`
  records the second reading: `parse_tls_handshake` reads a handshake length of `0x303030`,
  which passes the end of the record, so the library entry point returns nothing and raises
  no exception. **This round writes no fuzz target for `_parse_server_hello` and it audits
  no sibling extension branch**, which #617 names as two suggestions, and a separate issue
  holds each one. **The conformance suite reports 1635 passed, 143 skipped and 140 xfailed
  before the repair and the same three counts after it**, so no fingerprint moves. New file
  `tests/test_tls_utils.py` holds the five cases.

- **The floating-date reader cuts a code span before it matches** (#589). Round
  217. **`floating_sentences` of `tests/test_batch_gate_protection_rule.py` read a code
  span as prose**, so an identifier that holds a barred word failed a case that no prose
  sentence broke. #586 wrote a sentence that states the cost of a fetch and names the
  command `git gc --prune=now`, and
  `test_no_live_sentence_of_the_rule_file_dates_itself_against_the_reader` reported it:
  `AssertionError: .claude/rules/batch-gate.md dates these sentences against the day a
  reader reads them, and this file records the cost of a reading quoted as a standing
  fact: ['The command costs 40 KB, after `git gc --prune=now` on each read.']`. **The
  sentence names no reading day.** `FLOATING_DATE` holds `\bnow\b`, and `--prune=now`
  carries that word inside a code span, because `=` closes a word boundary.
  **`.claude/rules/ste.md` reproduces code, configuration, commands, identifiers and paths
  verbatim**, under `## What is not rewritten`, so a reader that measures prose reads no
  code span. **This round wrote no second reader**, and it called `without_quoted` of
  `tests/test_ruling_vocabulary.py`, which #548 records and round 210 repaired. **The
  reader reports the sentence the file holds and never the cut form**, so the cut reaches
  the match alone and a reader of the failure reads the text of the file.
  **Sixteen cases came first and eight of them failed against the committed reader**: six
  parameter sets of `test_the_floating_date_reader_reads_no_barred_word_of_a_code_span`,
  which name `git gc --prune=now`, `git log --since=now`, `--date=today`,
  `docs/nowadays.md`, `pytest -k recently` and `CURRENTLY=1`, beside
  `test_the_floating_date_reader_reads_no_barred_word_of_a_fenced_block` and
  `test_the_live_floating_date_case_passes_on_a_code_span_of_the_rule_file`. **Three cases
  drive the live case in both directions**: one writes the #586 sentence into the rule file
  and requires a pass, and two write a sentence that carries a barred word in prose and
  require a failure, where `PROSE_MUTATIONS` holds the bare `now` beside `currently`. **Each one restores the file in a `finally` block and
  then reads the restored text**, so a case that fails leaves the file as it found it.
  **Three cases prove that the cut removes the span alone**, where a barred word stands in
  the prose beside a code span. **`test_the_floating_date_reader_reads_the_sentences_of_the_rule_file`
  states the floor**, because a reader that finds no sentence reports a clean file rather
  than a measurement: the rule file holds 203 sentences against a floor of 100, and the cut
  keeps `required status check` in the prose.
  **Three cases record a limit rather than a repair.** A fenced block reaches the
  sentence reader, and the cut removes its content because the join pairs the opening
  fence with the closing one, which is an accident of the join and not a design. A code
  span that a full stop and a space split reaches two sentences, each half then carries
  one backtick, and the reader still reports it. An unclosed code span moves every pair
  after it, so the next span reports, and a stray backtick is a defect of the Markdown.
  **No sentence and no fenced block of the rule file meets any of the three readings
  today.** **A sweep of all 49 readers of `tests/` that
  match a pattern over prose found no second reachable instance, and it records three
  findings for a later round**: `COVERAGE_CLAIMS` of `tests/test_readme_contracts.py`,
  `BLANKET_WORD` of `tests/test_changelog_sentence_exemption.py` and `SET_SCOPE` of
  `tests/test_requirement_scope.py` each match over prose and cut no code span. **No
  collision reaches any of the three today**, because each one needs a multi-word phrase or
  a neighbouring word, and this round repairs none of them. **Six readers already cut a
  span**: `without_quoted` and `readable_prose` of `tests/test_ruling_vocabulary.py`,
  `without_code` of `tests/test_statistics_thread_term.py`, `sentences` of
  `tests/test_changelog_sentence_exemption.py`, `readable_prose` of
  `tests/test_documentation_version_claims.py` and `unfenced_lines` of
  `tests/release_body.py`. **The suite grows by the sixteen cases this round writes**:
  `pytest --collect-only` reads 6667 cases at the base commit `4a08fea` and 6683 here, and
  the unit suite reports 4707 passed, 7 skipped and 8 xfailed against 4691, 7 and 8 at the
  base. **The coverage count does not move**, because this round adds no statement to the
  package: `--cov=ja4plus` reports 4316 statements, 273 missed and 94 percent. **No file
  under `ja4plus/` changes and no fingerprint moves**, and the conformance suite reports
  1635 passed, 143 skipped and 140 xfailed.

- **One command fetches the two recorded change sets** (#586). Round
  216. **Each fetch of a shallow clone reads `.git/shallow`, and it refuses to finish
  where that file moved since the read.** #528 wrote two commands in the step `Fetch the
  two recorded change sets`, and each one rewrote that file on a clone of depth 1. Run
  https://github.com/Crank-Git/ja4plus/actions/runs/31452971377 holds the failure, a push
  of `master` at `2129964`, on job `test (ubuntu-latest, 3.13)`. The log reads
  `* [new ref]  46aa502ca47f3c29f3c5ece15e4e78500e2f59c5 -> refs/ja4plus/recorded-defect`
  and then `fatal: shallow file has changed since we read it`. **The first fetch succeeded
  and the second one failed**, which is the shape of a race and not of a broken reference.
  **One command that names both refspecs writes the shallow file once**, and the two
  refspecs name the same objects the two commands named.
  **A clone of depth 1 outside every worktree proves the one command**, and that proof
  needs no runner. The command reported `* [new ref]` twice, it exited 0, `git show-ref`
  read `refs/ja4plus/recorded-defect` and `refs/ja4plus/recorded-control`, and
  `git rev-parse` read the parent of each commit as `1fcec15` and `cb0ec62`. The two change
  sets then read 6 paths and 3 paths, which is the pair `recorded_change_set` needs.
  **The shallow file carried one line before the command and three after it**, so the one
  command writes the two boundaries the two commands wrote. **The cost is 40 KB**, measured
  after `git gc --prune=now` on each read: the clone holds 15088 KB and the fetch raises it
  to 15128 KB. #528 read 32 KB for the pair, against a clone of 14884 KB, and the object set
  does not move, so the difference is the growth of the repository between the two reads.
  **Three steps of the `test` job fetch, and the other two need no repair.** `Fetch the
  base commit of the pull request` and `Resolve the reference commit of a run that carries
  no pull request` each run one command, and they carry opposite `if` conditions, so one
  event reaches one of them. **The checkout writes the shallow file first**, so a
  pull-request job wrote it four times before this round and it writes it three times now.
  **`.github/workflows/test.yml` is the one workflow of this repository that fetches**, so
  no fourth shallow write stands anywhere else.
  **The cases came first and four of them failed**, each against the committed workflow:
  `assert 2 == 1` from
  `test_a_fetch_step_of_the_test_job_runs_one_git_fetch_command[Fetch the two recorded change sets]`,
  beside `test_the_test_job_fetches_the_two_recorded_change_sets`,
  `test_the_recorded_fetch_step_names_the_tag_that_holds_each_commit` and
  `test_the_batch_gate_rule_records_the_one_fetch_of_the_recorded_change_sets`.
  **`test_the_workflow_holds_no_fetch_step_this_list_omits` refuses a fourth fetch**, so a
  step a later round adds either reaches `FETCH_STEPS` or fails a case.
  **Two tags hold the commits the step fetches**, and the step names each tag beside its
  identifier. `record/412-defect` holds `46aa502ca47f3c29f3c5ece15e4e78500e2f59c5` and
  `record/429-control` holds `f140a5c318dfbe443b38b8f1a6a7df7d6b098cf0`. The project
  manager created both on 2026-08-10, after a branch sweep left the first commit reachable
  from no branch. **That reachability caused no measured failure, and the project manager
  stated it as the cause before reading the error.** The tags stand on their own reading: a
  commit a workflow fetches is a commit some reference must hold. **The step fetches the
  identifier and never the tag**, because a tag moves and an identifier does not, and a
  later sweep now finds the reference beside the commit it must keep. **A read of the
  provider on 2026-08-10 reports each tag as a commit and never a tag object**, so no
  reader has to dereference a tag.
  **Five manual runs of one head prove the step on the runner, and each one concluded
  `success` on all eleven jobs.** The runs are 31454475965, 31454481311, 31454485420,
  31454490643 and 31454494254, each at head `3e79d0e`. **The `test` job runs five jobs, so
  the five runs ran the repaired step 25 times and all 25 concluded `success`.**
  **A manual run reproduces the configuration that failed**, because the measurement of
  #586 is a push of `master` and each event carries no pull request. The step
  `Fetch the base commit of the pull request` therefore skipped on all 25 jobs, and
  `Resolve the reference commit of a run that carries no pull request` ran instead, so each
  job wrote the shallow file three times.
  **Warning: 25 green readings bound a rate and they prove no absence.** Zero failures in
  25 puts the failure rate under 12 percent at 95 percent confidence, and no lower. **The
  proof of this repair is the mechanism and not the count**: the step holds one command, so
  it writes the shallow file once, and the second write that failed no longer exists.
  **A manual run reads the branch head and not the merge result**, which
  `.claude/rules/batch-gate.md` states, so these runs prove the branch alone.
  **The suite grows by the fourteen cases this round writes.** `pytest --collect-only`
  reads 6653 cases at the base commit `90b93e2` and 6667 here, and the unit suite reports
  4691 passed, 7 skipped and 8 xfailed against 4677, 7 and 8 at the base. **The coverage
  count does not move**, because this round adds no statement to the package:
  `--cov=ja4plus` reports 4316 statements, 273 missed and 94 percent at the base commit and
  the same three readings here.
  **The self-review widened two readers and raised one defect that this round declines.**
  `step_block` now stops at the key of the next job as well as at the next step, so a call
  on the last step of a job reads no line of the job below it. `COMMAND_FETCH` now reads
  `run: git fetch` and `git -C <path> fetch` beside the block-scalar form, because a
  narrower pattern would miss a fetch and report agreement. **#589 holds the defect**:
  `floating_sentences` of `tests/test_batch_gate_protection_rule.py` reads a code span as
  prose, so `` `git gc --prune=now` `` failed a case that no prose sentence broke.
  **No file under `ja4plus/` changes and no fingerprint moves**, and the conformance suite
  reports 1635 passed, 143 skipped and 140 xfailed.

## [1.5.0] - 2026-12-01

Version 1.5.0 follows version 1.4.0, and no version stands between them. The date of the
heading above is the date this release reaches `master`. It carries rounds 271 to 275.

**The bump is minor and never patch**, because this release moves published values by
rulings that change rules, and not by the repair of a defect. It is never major, because it
adds no name, it removes no name and it renames none. **It does change the shape of one
value:** a JA4L or JA4LS value on a TCP connection now holds three parts, where it held
two. A caller that splits that value on `_` and expects two fields must read three.

**The reference moved.** FoxIO deleted its Python and Rust implementations, so the
conformance suite now reads the FoxIO Wireshark dissector at FoxIO commit `aaf2113`, with
the FoxIO Zeek package as the second reading (#814). Where the two disagree and the Zeek
package agrees with `ja4plus`, `ja4plus` keeps its value.

#### The fingerprints that move

| Method | Version 1.4.0 | Version 1.5.0 | Record |
|---|---|---|---|
| JA4, JA4S | A non-alphanumeric ALPN end byte writes `9`, so `68 ff` writes `h9`. | The high hex digit of the first byte and the low hex digit of the last, so `68 ff` writes `6f` and `ba ad` writes `bd`. This reverses the rule of version 1.4.0. | #811 |
| JA4, JA4S | No value on DTLS. | A DTLS hello writes the protocol character `d`, for example `dd1i440200_49bcda3e7ebf_18d1e47e0978`. A client that offers DTLS 1.3 and 1.2 writes `d2`, as every FoxIO tool does. | #828 |
| JA4H | The language code keeps whitespace and `-`, so `  en - US` writes `en  `. | It skips whitespace and `-`, and it writes a symbol as two hex digits, so `  en - US` writes `enus` and `*` writes `2a00`. | #812 |
| JA4H | The method code is the first two letters, so `PROPFIND` writes `pr`. | The 43-method table of the dissector, so `PROPFIND` writes `pf`, `COPY` writes `cy`, and a method outside the table writes `00`. | #838 |
| JA4H_r, JA4H_ro | A request with no cookie ends in `_`. | It ends in `__`. | #823 |
| JA4L, JA4LS (TCP) | Two parts, for example `2219_255`. | Three parts. Part c is the one-way latency of the application handshake, for example `781_238_9042`. The value is written when that handshake completes. | #825 |
| JA4L (TCP client) | The client point reads the ClientHello or the SSH banner. | It reads the bare ACK of the handshake, so `ssh-r.pcap` stream 0 writes `94_128_5421`. | #826 |
| JA4L (QUIC) | The first QUIC packet of a datagram. | Every QUIC packet of a datagram, so `tls3.pcapng` stream 25 writes `271_128_quic` where it wrote nothing. | #826 |
| JA4L (tunnel) | The TTL of the outer IP header. | The TTL of the innermost IP header, so `geneve.pcap` writes `125000_60` where it wrote `125000_200`. | #813 |

**A replay of the 44 committed captures writes 1793 values at version 1.4.0 and 1724 here,
and 1422 of them are unchanged.** 154 JA4H_r and JA4H_ro values gain the `__` ending. The
162 JA4L and JA4LS values of version 1.4.0 become 86, because a TCP value is now written
once the application handshake completes. The conformance suite reports 1698 passed, 145
skipped and 141 xfailed at version 1.4.0, and 2123 passed, 295 skipped and 346 xfailed
here, against the larger vector set of the new FoxIO pin.

`Crank-Git/ja4plus-go` holds the same rulings, and #887, #888, #897, #903, #906 and #927 of
that repository track its half.

## [1.4.0] - 2026-10-01

Version 1.4.0 follows version 1.3.0, and no version stands between them. The date of the
heading above is the date this release reaches `master`. It carries round 270.

**The bump is minor and never patch**, because this release moves published values by a
ruling that changes a rule, and not by the repair of a defect. It is never major, because it
adds no name, it removes no name and it renames none.

**The ALPN characters of JA4 and JA4S move on edge inputs** (#789). The maintainer ruled on
2026-10-01 UTC, and Crank-Git/ja4plus-go#801 ships the same rule in the Go library at
`v1.3.0`, so the two libraries write one value for each input.

| The first ALPN value | Version 1.3.0 | Version 1.4.0 |
|---|---|---|
| `68 ff` | `99` | `h9` |
| `ff 68` | `99` | `9h` |
| `2d` | `99` | `--` |
| `20` | `99` | two spaces |
| `ba ad` | `99` | `99` |
| A control byte at either end | `99` | `99` |

**No value of a FoxIO capture moves.** A replay of the 41 committed captures writes 826 values
at version 1.3.0 and 826 here, and 2 differ. Both sit on `alpn-condition.pcap`, which this
project built. The conformance suite reports 1702 passed, 145 skipped and 137 xfailed at
version 1.3.0, and 1698 passed, 145 skipped and 141 xfailed here.

## [1.3.0] - 2026-09-30

Version 1.3.0 follows version 1.2.2, and no version stands between them. The date of the
heading above is the date this release reaches `master`. It carries rounds 268 and 269.

**The bump is minor and never patch.** This release adds published names: the
`ja4plus.scan` package, the `ja4plus scan` subcommand and the `scan` extra. It removes no
name and it renames none.

**JA4 reads a ClientHello that spans TCP segments** (#772). A post-quantum key share makes
a current browser ClientHello longer than one TCP segment, and the fingerprinter read each
segment alone, so it wrote no JA4 value for such a hello. **A caller now receives a JA4
value for that traffic where it received none before.** The fingerprinter holds the client
payload of a connection in a bounded table until the hello is complete, and a gap stops
the read at the first byte that has not arrived.

**Two readers now write the FoxIO value.**

| Method | Input | Version 1.2.2 | Version 1.3.0 | Issue |
|---|---|---|---|---|
| JA4 | A ClientHello with a GREASE value among its signature algorithms | Hashes the GREASE value | Removes it, as FoxIO `d66336ef` does | #773 |
| JA4T, JA4TS | A SYN or SYN-ACK with a repeated MSS option or window scale option | Keeps the first value | Keeps the last value, as the FoxIO Rust, Wireshark and Zeek sources do | #774 |

**No value of the committed corpus moves.** A replay of 77 captures writes one new value,
the JA4 of `sigalg-grease.pcapng` frame 5, which equals the FoxIO value. Every other value
is byte-identical. No committed capture carries a repeated TCP option or a signature
algorithm GREASE value.

**`ja4plus scan` adds JA4TScan, the FoxIO active TCP server fingerprint** (#775, #776). The
scanner sends one SYN to each IPv4 target and reads the SYN-ACK and its retransmissions.
**It is the one part of the package that sends packets**, so it lives behind the `scan`
extra and no passive module imports it. **The library changes no firewall state**, and
the command prints the rules the operator adds. `docs/specs/features/12-active-scan.md`
states the requirements. The project now implements all twelve FoxIO methods.

**The FoxIO pin moves from `27f0cbf9` to `16b96d95`**, and `sigalg-grease.pcapng` joins the
vectors. The conformance suite reports 1684 passed, 142 skipped and 138 xfailed at version
1.2.2, and 1702 passed, 145 skipped and 137 xfailed here.

## [1.2.2] - 2026-09-29

Version 1.2.2 follows version 1.2.1, and no version stands between them. The date of the
heading above is the date this release reaches `master`. It carries round 267.

**The bump is patch and never minor.** This release adds no published name, it removes
none, and it renames none.

**One reader stops producing a wrong value.** The QUIC CRYPTO reader filled each gap
between fragments with zero bytes (#762). Where a ClientHello arrived out of order across
datagrams, and its last fragment arrived before a middle one, the reader parsed the zero
bytes and wrote a JA4 value that describes no traffic. **The reader now waits for every
byte**, and it writes the correct value when the gap fills. The same reader serves the
ServerHello check and the JA4S reader, so each one waits in the same way.

**No value of the committed corpus moves.** A replay of all 38 committed captures writes
788 values at version 1.2.1 and 788 here, and the two dumps are byte-identical. No committed
capture carries a CRYPTO gap. **A caller whose traffic carried such a gap sees a wrong JA4
value go away, and the correct one takes its place.**

**The conformance suite holds its reading.** It reports 1684 passed, 142 skipped and 138
xfailed at version 1.2.1 and here.

**Three pins of the `dev` and `docs` extras move**, and no runtime dependency moves: `build`
1.6.1, `ruff` 0.16.9 and `mkdocstrings-python` 2.0.9.

## [1.2.1] - 2026-08-16

Version 1.2.1 follows version 1.2.0, and no version stands between them. The date of the
heading above is the date this release reaches `master`. It carries rounds 249 to 266.

**The bump is patch and never minor.** This release adds no published name, it removes
none, and it renames none. **No fingerprint value moves.** A replay of all 38 committed
captures writes 788 values at version 1.2.0 and 788 at this version, and the two dumps are
byte-identical.

**One user-visible output is repaired.** `Processor.close_open_windows` dropped the four
endpoint fields of every value it published, so the command printed `unknown` in place of
the address pair (#742). **28 values of the committed corpus reach that path and 22 of
them printed `unknown`.** The 22 are JA4L values, and the 6 JA4SSH values already printed
a pair. **The loss sat downstream of every guard**, because each guard read a fingerprint
entry and the entry always carried the correct pair.

**One published value changes the frame that carries it, and it changes no text.** The
QUIC `JA4L-S` value now emits from the packet that fills point `D` (#606). **Seven values
move frame and no value is removed.** A caller that reads one value for one connection
sees no change. A caller that correlates a value to a frame reads a different frame for
those seven. `chrome-cloudflare-quic-with-secrets.pcapng` moves 49 to 52, `ssh2.pcapng`
moves 1140 to 1147, and `tls3.pcapng` moves 144 to 147, 149 to 153, 155 to 162, 159 to 167
and 303 to 312.

**One reader adopts the bound the Go port already holds.** `get_stream` truncates the
reassembled run at the byte cap, under parity rule 2 (#697). **The truncation removes no
byte today**, because the admission rule refuses the segment that would cross the cap.

**The conformance suite holds its reading.** It reports 1676 passed, 142 skipped and 138
xfailed at version 1.2.0 and 1684 passed, 142 skipped and 138 xfailed here, against 138
keys of `tests/foxio_deviations.json` on both sides. **The rise of 8 is the cases #736
added and it is no value that moved.**

**Three readings of this release record a limit rather than repair one.** The conformance
suite discriminates no emission frame move, because only the FoxIO Wireshark dissector
states the frame that carries a value (#736). No case of this repository refuses a
written-up report that an agent never returned, because the record a case would need is
the session transcript (#720). The decryption non-goal of #129 stands, and its reversal
condition now names a release of the Go port and a re-measurement against this corpus
(#621, #593).

**The prose of the repository takes the US spelling** (#663). No identifier moved, no
output field moved, and no name a caller reads moved.

## [1.2.0] - 2026-08-15

Version 1.2.0 follows version 1.1.1, and no version stands between them. The date of the
heading above is the date this release reaches `master`. It carries rounds 219 to 248.

**The bump is minor and never patch**, because this release adds published names and it
moves published values. It is never major, because it removes no name and it renames none.

**Four published names arrive.** `JA4H` fills the sorted raw form, so the `raw` field of a
JA4H result carries a value where it carried `null` (#600). `--types ja4ls` selects the
JA4LS values alone, and `--types ja4l` still selects the client values and the server
values, so no caller of version 1.1.1 sees a change (#605).
`JA4SSHFingerprinter.close_connection_window` publishes the window that one connection
holds open and then removes that connection (#598). The mapping lookup reads both forms of
an empty-list value, so a certificate that carries an empty list matches the rows the
bundled FoxIO file holds (#639).

**Six readings move a value.** JA4X hashes an empty object identifier list and JA4H part b
hashes an empty header list, each under the ruling of 2026-08-14 (#619, #612). JA4TS
publishes the four-part value on a reset of a connection that holds one SYN-ACK (#609).
JA4T reads the TCP header that an ICMP error message quotes (#610). JA4 and JA4S read the
inner UDP layer of a tunneled packet, and JA4D and JA4D6 read it too (#594, #646). JA4H
reads a request path that holds a space, and the header block terminator matches either
line ending (#612, #614, #630).

**The conformance suite moves from 1635 passed, 143 skipped and 140 xfailed at version
1.1.1, to 1676 passed, 142 skipped and 138 xfailed here.** Three deviations closed and one
opened. #609 closed frames 849 and 850 of `ssh2.pcapng` and frame 174 of
`browsers-x509.pcapng`. #612 registered `gre-erspan-vxlan.pcap/JA4H`, where this port
produces a value the FoxIO Python file holds no key for and the Wireshark dissector holds
byte for byte. `tests/foxio_deviations.json` holds 138 keys against the 138 xfailed cases.

**One repair of this release bounds a cost that a crafted packet reaches.** #612 widened
the request line pattern and its own self-review measured a quadratic backtracking cost
before the merge: a crafted request line of 32000 spaces cost 3017.9 milliseconds against
0.630 milliseconds on the repaired form, and `is_http_request` reads 8192 bytes of every
TCP payload. **The released form carries the repair**, and three timing cases hold the
bound. #650 records the general rule that a regular expression taken from `ja4plus-go`
carries no statement of its cost, because Go runs a finite automaton and Python `re`
backtracks.

**`requires-python` reads `>=3.10`, as it reads at version 1.1.1**, so every environment
that installs version 1.1.1 installs this release. **The classifier holds at
`Development Status :: 5 - Production/Stable`**, and `classifier_disagreement` of
`tests/version_gate.py` agrees at 1.2.0. `ja4plus/__init__.py` declares the version as a
plain string, and `pyproject.toml` moves no line, because it reads the value from the
syntax tree of the package.

**Five issues of this cycle closed with no code, because the defect each one describes
does not exist in this port**: #596, #599, #604, #629 and #623.


- **`ja4plus/__init__.py:101` declares version 1.2.0** (#700). Round
  249. **Two records carry this release.** The declaration reads `1.2.0` as a plain
  string, and `CHANGELOG.md` gains a dated `## [1.2.0] - 2026-08-15` section.
  `pyproject.toml` moves no line, because it declares no version and reads the value from
  the syntax tree of the package. **The bump is minor and never patch**, because this
  release adds four published names and moves several fingerprint values. It is never
  major, because it removes no name and it renames none. **`requires-python` reads
  `>=3.10`, as it reads at version 1.1.1**, so every environment that installs version
  1.1.1 installs this release. **The classifier holds at `Development Status :: 5 -
  Production/Stable`**, which #69 ruled arrives at version 1.0.0 and holds from there.
  **`docs/migration-0.6-to-1.0.md` names the declared version**, and
  `test_the_migration_page_states_the_released_version_it_moves_from` reads that page
  against `__version__`. The preamble of that page stated that the declared release moves
  no fingerprint, and version 1.2.0 falsifies that sentence, so the preamble now states
  which values move and names the `## [1.2.0]` section as the record a reader of version
  1.1.1 reads. **No row of the breaking-change table moves**, because every row states
  what version 1.0.0 changed against version 0.6.0. **The conformance suite reports 1676
  passed, 142 skipped and 138 xfailed**, and `tests/foxio_deviations.json` holds 138 keys
  against that count. **This round publishes nothing.** It creates no release, it writes
  no tag, and it starts no workflow.
## [1.1.1] - 2026-08-15

Version 1.1.1 follows version 1.1.0, and no version stands between them. The date of the
heading above is the date this release reaches `master`.

**Version 1.1.1 repairs one crash and it carries no other change.** `_parse_server_hello`
raised `IndexError` on a crafted ServerHello, and #617 records the whole reading. A record
that declares two bytes of the `supported_versions` extension and supplies none reached the
defect. A crafted packet therefore stopped a caller of the library. The entry of #617 above
states the repair, the cases and the counts.

**The bump is patch and never minor.** The repair moves no published name, it moves no
output field, and it moves no fingerprint. `requires-python` reads `>=3.10` here, as it
reads at version 1.1.0, so every environment that installs version 1.1.0 installs this
release. The conformance suite reports 1635 passed, 143 skipped and 140 xfailed at version
1.1.0, and it reports the same three counts here.

**The classifier holds at `Development Status :: 5 - Production/Stable`**, and
`classifier_disagreement` of `tests/version_gate.py` agrees at 1.1.1. `ja4plus/__init__.py`
declares the version as a plain string, and `pyproject.toml` moves no line, because it
reads the value from the syntax tree of the package.

## [1.1.0] - 2026-08-10

**Warning: read this paragraph before you upgrade. Version 1.1.0 removes Python 3.9 from
the supported set.** `requires-python` reads `>=3.10`, so a Python 3.9 environment installs
this release nowhere. **Version 1.0.1 is the release that still installs on Python 3.9.**
Python 3.9 reached its end of life in October 2025, and #575 records the ruling.

**`requires-python` is part of the published interface, so this move is breaking.** A patch
release promises that an environment which installed the version before it installs the new
one, and this release cannot promise that. The version therefore takes a minor bump and
never a patch bump. **The two breaking-change tables of the version 1.0.0 section hold
version 0.6.0 against version 1.0.0.** This section records the move instead, because those
tables do not. The entry of #575 states the same rule.

Version 1.1.0 follows version 1.0.1, and no version stands between them. The date of the
heading above is the date this release reaches `master`.

**The interpreter floor is the one interface change.** **No behaviour changes and no
fingerprint moves.** The conformance suite reports 1635 passed, 143 skipped and 140 xfailed
at version 1.0.1, and it reports the same three counts here. **No published name changes.**
`ja4plus/__init__.py` promises the same 25 top-level names version 1.0.0 promised, so a
caller that already runs Python 3.10 upgrades and edits no line. **The classifier holds at
`Development Status :: 5 - Production/Stable`**, because #69 ruled that the line arrives at
version 1.0.0 and holds from there.

Version 1.1.0 carries the four changes of one batch, and it carries no other change.

1. Python 3.9 leaves the supported set, and five records state the new floor (#575).
2. Three action pins move, and the prose beside each pin moves with it (#577).
3. Five development pins reach the releases Python 3.10 unblocks (#576).
4. The version reaches 1.1.0, and the 28 stale interpreter comments of the package state a
   live reason (#578).

- **The version reaches 1.1.0, and every interpreter comment of the package states a live
  reason** (#578). Round
  215. **Two records carry this release.** `ja4plus/__init__.py:101` declares `1.1.0` as a
  plain string, and `CHANGELOG.md` gains this dated `## [1.1.0] - 2026-08-10` section.
  `pyproject.toml` moves no line, because it declares no version and reads the value from
  the syntax tree of the package. **The plain string assignment stays**, because #67
  measured that a computed value makes a build import the package and every dependency it
  loads. **The classifier stays where version 1.0.0 wrote it**, and `classifier_disagreement`
  of `tests/version_gate.py` agrees at 1.1.0: `expected_classifier` splits the major number,
  reads 1, and returns the stable line `pyproject.toml` already holds. **The bump is minor
  and never patch**, because #575 moved `requires-python` from `>=3.9` to `>=3.10` and that
  field is part of the published interface.
  **28 sources under `ja4plus/` held a comment that this release makes false.** Each one
  read a variant of ``# Python 3.9 is the floor, and it evaluates no annotation written as
  `str | None` without this import.``, and `ja4plus/processor.py` read the same sentence
  against `list[str]`. **#575 could not repair them, because its own criteria barred a
  change under `ja4plus/`**, and it declared the decline rather than hiding it. **A comment
  that states a superseded reason is a defect**, because a reader takes it for the live
  reason. Each of the 28 now reads `# This import makes every annotation a string. No
  annotation therefore evaluates at import time, and a forward reference needs no quotation
  mark.` **The import stays in every one of the 28**, because `from __future__ import
  annotations` still defers every annotation and `ja4plus/processor.py` reads a name that
  only `if TYPE_CHECKING:` imports.
  **New cases hold the comments of the package against `requires-python`**, so the next
  interpreter change cannot leave a stale comment behind. #575 built
  `tests/test_interpreter_set.py` for the configuration records and the prose pages, and
  that reader reached no comment of the package. `package_sources` asks git for the tracked
  sources, `comments_of` tokenizes one source and returns a comment and no docstring, and
  `stale_comments` reports every comment that names an interpreter below the floor.
  **The reader asks git and it walks no directory**, because a walk reads the sources of
  every live worker worktree, which #473 records. **The case came first and it failed on the
  28 committed comments**:
  ``AssertionError: these comments name a dropped interpreter: {'ja4plus/__init__.py': ['# Python 3.9 is the floor, and it evaluates no annotation written as `str | None`'], ...}``,
  reporting 28 entries. **A docstring records a past measurement, so the reader reads a
  comment alone**, and `test_the_comment_reader_reads_a_comment_and_no_docstring` states
  that. Seven more cases drive the two readers over text this file holds, and
  `test_the_source_reader_finds_the_package` refuses a read of git that returns nothing.
  **The sweep reads each source as `utf-8-sig`**, because `tokenize` reports a `TokenError`
  on a byte-order mark and such a source would error rather than report its comments. The
  self-review raised that reading, and it raised the source count of the floor comment,
  which a read of 2026-08-10 puts at 31.
  **The change under `ja4plus/` is proven and never asserted**, and #484 records the
  technique. Every one of the 28 sources parses at the base commit `f34e31d` and at the head,
  each tree loses every docstring, and `ast.dump` compares the two. **27 of the 28 trees are
  identical, because a comment carries no syntax node at all.** `ja4plus/__init__.py` is the
  one file whose tree moves, and it moves by the one string constant of the bump: the tree
  reads identical once `__version__` reads the base value again.
  **The coverage count does not move**, because a comment carries no statement: `--cov=ja4plus`
  reports 4316 statements, 273 missed and 94 percent at the base commit and the same three
  readings here, which is the reading #548 took.
  **The suite grows by the nine cases this round writes.** `pytest --collect-only` reads
  6644 cases at the base commit `f34e31d` and 6653 here, and the unit suite reports 4677
  passed, 7 skipped and 8 xfailed against 4668, 7 and 8 at the base.
  **Two proofs stand beside the five gates, because no continuous-integration job runs
  `.github/workflows/publish.yml`.** A build environment that holds neither `scapy` nor
  `cryptography` produced `ja4plus-1.1.0.tar.gz` and `ja4plus-1.1.0-py3-none-any.whl`, and
  each artifact reads `1.1.0` from its own metadata. **`Requires-Python` reads `>=3.10` on
  both artifacts**, which is the promise this release changes. The artifact proves that
  value, and `pyproject.toml` only asserts it.
  `python -m tests.release_verification --dist dist` then ran the five checks of step 3 of
  `.claude/skills/release/SKILL.md` and reported the release ready to publish.
  **`python -m tests.release_body` writes a body of 7686 characters against the
  limit of 125000**, and that body opens with the dated `## [1.1.0]` heading.
  **This round publishes nothing.** It creates no release, it writes no tag, and it starts
  no workflow.

## [1.0.1] - 2026-08-10

Version 1.0.1 follows version 1.0.0, and no version stands between them. The date of the
heading above is the date this release reaches `master`.

**No behaviour changes and no fingerprint moves.** The conformance suite reports 1635
passed, 143 skipped and 140 xfailed at version 1.0.0, and it reports the same three
counts here. **No published name changes.** `ja4plus/__init__.py` promises the same 25
top-level names version 1.0.0 promised, so a caller upgrades and edits no line. The
version string reaches no fingerprint, and the count above measures that rather than
asserts it.

Version 1.0.1 carries the three repairs of one batch, and it carries no other change.

1. The release body names every link absolutely, against the tag of the version (#566).
2. The interface table of [`docs/api_reference.md`](docs/api_reference.md) names every
   published name, and [`docs/migration-0.6-to-1.0.md`](docs/migration-0.6-to-1.0.md)
   states a sentence a reader can use (#562).
3. The ruling vocabulary case reads the Python prose corpus beside the Markdown corpus
   (#548).

**The source distribution and the wheel both change.** The source distribution ships
`docs/` and `CHANGELOG.md`, and the vocabulary repair edits docstrings under `ja4plus/`.
The classifier holds at `Development Status :: 5 - Production/Stable`, because #69 ruled
that the line arrives at version 1.0.0 and holds from there.

- **The version reaches 1.0.1** (#567). Round
  211. Three lines carry this release. `ja4plus/__init__.py:101` declares `1.0.1` as a
  plain string, this section states what the release carries, and `pyproject.toml` moves
  no line at all. **The plain string assignment stays**, because #67 measured that
  `setuptools` reads the value from the syntax tree, and a computed value makes a build
  import the package and every dependency it loads. **`pyproject.toml` declares no
  version**, so the bump edits one file and the two records cannot disagree. **The
  classifier stays where version 1.0.0 wrote it**, and `classifier_disagreement` of
  `tests/version_gate.py` reads the same line at 1.0.1: `expected_classifier` splits the
  major number, reads 1, and returns `Development Status :: 5 - Production/Stable`, which
  is the line `pyproject.toml` already holds. **The case came first and it failed on the
  bump**: ``AssertionError: `CHANGELOG.md` holds no `## [1.0.1]` section, and it holds
  ['1.0.0', '0.6.0']``, beside ``AssertionError: `CHANGELOG.md` holds no `## [1.0.1]`
  heading`` from `release_date_disagreement`. **The section states a release date and
  never the word round 207 bars**, so the second reader passes on the dated heading. **The
  release carries no behaviour change**, and the conformance suite reports 1635 passed,
  143 skipped and 140 xfailed before this round and the same three counts after it.
  **Two proofs stand beside the five gates, because no continuous-integration job runs
  `.github/workflows/publish.yml`.** A build environment that holds neither `scapy` nor
  `cryptography` produced `ja4plus-1.0.1.tar.gz` and
  `ja4plus-1.0.1-py3-none-any.whl`, and each artifact reads `1.0.1` from its own metadata.
  `python -m tests.release_verification --dist dist` then ran the five checks of step 3 of
  `.claude/skills/release/SKILL.md` and reported the release ready to publish.
  **`python -m tests.release_body` writes a body of 4815 characters against the limit of
  125000**, and that body opens with the dated `## [1.0.1]` heading. **#566 writes every
  relative target of the body against the tag**, so the interface-table link of the
  list above reads
  ``[`docs/api_reference.md`](https://github.com/Crank-Git/ja4plus/blob/v1.0.1/docs/api_reference.md)``
  in the body, and it keeps its relative form in this record.
  **The coverage count does not move**, because a version string is one statement that the
  suite already runs: `--cov=ja4plus` reports 4316 statements, 273 missed and 94 percent,
  which is the reading #548 took. **This round writes no case**, because
  `test_the_changelog_holds_a_section_for_the_declared_version` already reads the
  declaration against the record, and the bump is what makes it fail. `pytest
  --collect-only` reads 4646 cases at the base commit `3c65146` and 4646 here, and the
  unit suite reports 4631 passed, 7 skipped and 8 xfailed.
  **This round publishes nothing.** It creates no release, it writes no tag, and it starts
  no workflow.

## [1.0.0] - 2026-08-10

Version 1.0.0 follows version 0.6.0, and no version stands between them. The date of the
heading above is the date `dev` reaches `master`.

`FR-documentation-13` asks this file to record every breaking change of the release. The
two tables below name each one and cite the round that records it. The entries under
`### Added`, `### Changed`, `### Fixed` and `### Removed` hold the whole detail.
[`docs/migration-0.6-to-1.0.md`](docs/migration-0.6-to-1.0.md) states the old form, the new
form and the reason for each change, so read that page before you upgrade.

**Warning: a fingerprint of version 0.6.0 and a fingerprint of version 1.0.0 are not always
comparable.** Read [The fingerprints that move](#the-fingerprints-that-move) before you
compare two sets of results. That table holds eight rows. Seven of them move a value a tool
may have stored, and #214 adds a value that version 0.6.0 never produced.

`tests/test_release_notes.py` holds the two tables against the record. A change that
`CHANGELOG.md` marks `**BREAKING`, and a change that the migration page records, reaches a
row below or fails a case. A list that a reader keeps by hand goes stale on the day the
next breaking change lands, and a case does not.

### The breaking changes

#### The interface changes

| Change | Record |
|---|---|
| `Processor.process_packet` returns a list of `FingerprintResult` objects, and no longer a list of dictionaries. | Round 90, #45 |
| `JA4DBClient.lookup` returns a frozen `LookupResult`, and no longer a dictionary. | Round 122, #59 |
| Item access on a `LookupResult` works for one major version, and it raises a `DeprecationWarning`. | Round 123, #364 |
| `JA4DBClient()` reaches no network, and `JA4DBClient(allow_remote=True)` opts in. | Round 117, #57 |
| `allow_remote` is the first argument of `JA4DBClient`, so `JA4DBClient(100)` raises a `TypeError`. | Round 117, #57 |
| `ja4plus db update` writes the cache directory of the platform, and no longer the installed package. | Round 121, #61 |
| `ja4plus watch` reads an interface, and `ja4plus live` stays as an alias of it. | Round 101, #53 |
| The `ja4plus.collector` module leaves the package, so `import ja4plus.collector` raises a `ModuleNotFoundError`. | Round 71, #191 |
| The `json` format and the `csv` format write four address fields, and no longer one composite `source` field. | Round 96, #49 |
| The command writes every result to standard output and every diagnostic to standard error. | Round 95, #52 |
| The monitor opens the capture socket to test the privilege, and no longer reads `os.geteuid()`. | Round 104, #56 |
| `compute_ja4x_from_pem` and `compute_ja4x_from_der` raise where an unreadable input returned `None`. | Round 133, #319 |
| `requires-python` moves from `>=3.8` to `>=3.9`. | Round 135, #76 |

#### The fingerprints that move

| Change | Record |
|---|---|
| JA4SSH emits one fingerprint for every 200 SSH packets, and no longer one for every 10. | Round 9, #28 |
| JA4SSH counts an SSH message, and no longer a TCP segment that carries a payload. | #98 |
| JA4SSH counts a true bare ACK alone. | #92 |
| JA4SSH emits every window a connection leaves open, so a capture produces one more value. | #214 |
| JA4L and JA4LS report a one-way latency, and no longer a round-trip time. | #88 |
| The JA4L QUIC server point reads the Initial packet whose TLS handshake type is `2`. | #102 |
| Both JA4S raw fields hold the extension list in wire order. | #108 |
| JA4 and JA4S write `s2` for the version `0x0002`, and FoxIO retracted the earlier reading. | #227 |

**Two further changes narrow the published interface, and the sweep of #395 judged each one
marginal.** `ja4plus.__all__` names 25 entries, so a `from ja4plus import *` that read a
name outside the 25 loses it, under Round 90, #47. `import ja4plus` registers the tunnel
dissectors of scapy for the whole process, under Round 12, #94.

**The record and the migration page name the same breaking changes.** #319 narrowed
`compute_ja4x_from_pem` and `compute_ja4x_from_der`, and #397 recorded the change. The
interface table above carries the row, and #66 found that `docs/migration-0.6-to-1.0.md`
held none. #66 edited no page of another issue. #399 added the row, and #403 corrected
this paragraph.
`tests/test_release_notes.py::test_every_breaking_change_of_the_record_reaches_the_migration_page`
holds every breaking change of this record against a row of that page.

### Added

- **The publish workflow builds the release and verifies it in a clean environment before it
  publishes** (#68). Round 188. `FR-release-4` to `FR-release-9` state the checks, and
  `.github/workflows/publish.yml` held two steps before this round: `python -m build` and the
  upload. **Nothing stood between the build and PyPI, and a publish to PyPI cannot be
  undone.** New file `tests/release_verification.py` holds the whole check, and the workflow
  runs it in one step in front of the upload step. It builds both artifacts, reads them with
  `twine check`, installs the wheel into a clean environment, runs the console script of that
  environment, and runs the conformance suite against the installed package. **The
  conformance suite lives under `tests/`, and #455 removed `tests/` from the wheel**, so the
  suite comes from the checkout and the package comes from the environment. **A run that
  starts in the repository root reads the source tree and proves nothing about the wheel.**
  `python -m` puts the working directory on `sys.path`, and `pytest` inserts the parent of the
  `tests` package there as well, and both paths hold `ja4plus/`. `verification_root` copies
  the suite and `pyproject.toml` to a directory that holds no package source, and the check
  reads `ja4plus.__file__` from that directory before it runs one case. A measurement of
  2026-08-10 reports both directions from one clean environment: the copied root resolves
  `<site-packages>/ja4plus/__init__.py` and the repository root resolves the checkout.
  **This round rewrites no part of the repair #408 built.** It imports `build_artifacts`,
  `create_clean_environment`, `package_file_of` and `run_probe` of
  `tests/test_installed_wheel.py`, which scrub `PYTHONPATH`, set `PYTHONNOUSERSITE` and assert
  that `pip` wrote the package into `site-packages`. **An aggregate over an empty set passes**,
  so three floors stand in the check: `twine check` refuses an empty file list, the `PASSED`
  count reads 2 against two files, and `compare_collections` refuses a clean environment whose
  case list differs from the checkout. The clean environment collected 1809 cases against 1809
  in the checkout, and the run reported 1532 passed, 143 skipped and 134 xfailed, which are the
  three counts the checkout reports. **A fourth floor came from the self-review, and it is the
  one that mattered.** The first form of the check read the exit status of the conformance run
  alone, and `pytest` reports a run whose every case skipped as a success. A vector tree the
  copy missed would then have printed `release check: PASSED`. `passing_summary` now reads the
  summary line, refuses a passed count of zero and refuses a summary that names a failure, and
  `verify` keeps the line it read. A run reduced to a collection refuses the release with
  `RuntimeError: the conformance run wrote no passed count: '1809 tests collected in 0.23s'`.
  New file `tests/test_publish_workflow.py` holds 28 cases, 10 of them under the
  `installed_wheel` marker. **The cases came first**, and the whole file
  failed to collect against the base commit `589c5ee` with
  `ModuleNotFoundError: No module named 'tests.release_verification'`. **Three mutations prove
  the cases bite, and each one was restored.** The workflow of the base commit fails 2 cases,
  one reading `publish.yml runs 'python -m tests.release_verification' in 0 steps`. A check
  that reads `ja4plus.__file__` from the repository root fails 1 case, which reports the
  checkout path against the `site-packages` path. A file list cut to its first entry refuses
  the release with `the clean environment collected 202 cases against 1809 in the checkout`.
  **A workflow step that never runs cannot fail**, and no case here starts the publish
  workflow, because a run of it would publish. The cases read the step order as text and run
  the check itself. The `installed-wheel` job of `.github/workflows/test.yml` now runs the
  marker over `tests/` rather than over one file, because a command that names one file runs
  none of the cases this round adds. The `dev` extra of `pyproject.toml` gains
  `twine==6.2.0`. **7.0.0 is the newest release and this pin declines it**, because it
  requires Python 3.10 and the matrix runs Python 3.9, which is the reading #446 records for
  `pytest` and `build`. `.claude/skills/release/SKILL.md` held the same trap in step 5 and it
  now runs the same command. `docs/specs/features/09-release.md` gains six behaviour rules,
  six edge cases and two file entries. No file under `ja4plus/` changes and no fingerprint
  moves. The conformance suite reports 1532 passed, 143 skipped and 134 xfailed on the base
  commit and the same three counts after. Coverage holds at 94% with 4292 statements and 273
  misses.

- **The publish workflow reaches TestPyPI on a manual event, and the release body holds the
  summary and the breaking-change tables of the version** (#70).
  Round 191. `FR-release-13` and `FR-release-14` state the two requirements, and
  `.github/workflows/publish.yml` held one event and one job before this round. **A manual
  trigger on a publish workflow creates a path to PyPI**, so the project manager ruled that
  the dry run must be structurally incapable of reaching the real index. The file now holds
  two events and two jobs, and each job accepts one event. The published-release event runs
  the `publish` job, which names the `pypi` environment and states no repository URL. The
  manual event runs the `dry-run` job, which names the `testpypi` environment and states
  `https://test.pypi.org/legacy/`. **The manual trigger declares no input**, because an
  input that selected the index is the hazard the separation removes. Each environment name
  and the repository URL are literals of the file, so no value a caller chooses reaches
  either one. **The dry run runs the same verification as the release**, because a dry run
  that skipped the check would prove the publisher and not the artifact. `FR-release-14`
  puts the changelog record of the version in the release body, and new file
  `tests/release_body.py` builds it. **The whole `## [1.0.0]` section is 242778 characters
  and the provider accepts 125000**, so the requirement as first written cannot hold. The
  user ruled on 2026-08-10 that the body holds a named part and links `CHANGELOG.md` at the
  tag for the rest, and the named part is the summary and the two breaking-change tables.
  `CHANGELOG.md` keeps every row it holds, no round entry moves, and this round rewrites
  nothing. The body a release of version 1.0.0 carries measures 4727 characters.
  **The reader truncates nothing**, because a truncated section reads as complete and is
  not, and the choice of what to drop belongs to the maintainer. A named part above the
  limit fails the reader, the step fails, and the release publishes nothing. **A `####`
  heading of a breaking-change table carries one more mark than a part heading**, so the
  reader keeps both tables and stops at the entry list. A section that names no breaking
  change reaches the body in whole, and the `## [0.6.0]` section is such a section. **The
  reader matches a whole heading line, and it reads no line of a code block.** The
  self-review raised both cases and a run raised neither. A summary paragraph that names
  `### The breaking changes` in prose, and a code block that quotes the heading, would each
  end the named part above the tables it exists to carry, and **such a reader reports no
  fault**, because it returns a part that reads as complete and is not. A line anchor alone
  does not close the second case, because a line inside a code block opens a line of the
  file like any other, so `breaking_heading_end` tracks the code fence. The
  link names the tag and never the default branch, because a link to the default branch
  moves under the reader after the next merge. **The release-body step stands in front of
  the publish step**, so a changelog that holds no section for the version fails the release
  and publishes nothing. **The value of a case here is the direction it fails in**, so six
  mutations of the workflow and seven of the reader prove both directions, and each one was
  written to disk, measured and restored. The workflow compared equal by digest
  `36941ecb201aed94a19d8c63ee920144beafbda00e205e6c55059f7f5d0916d1` after the restore. A
  `dry-run` job that takes the environment `pypi` fails
  `test_each_job_of_the_publish_workflow_names_its_environment_as_a_literal`. A `dry-run`
  job that reads its repository URL from an input fails
  `test_the_manual_path_of_the_publish_workflow_reaches_no_real_index`. A `publish` job that
  takes the TestPyPI repository URL fails
  `test_the_release_path_of_the_publish_workflow_reaches_no_test_index`. Two jobs that lose
  their condition fail `test_each_job_of_the_publish_workflow_accepts_one_event`. A manual
  trigger that declares an input fails
  `test_the_manual_trigger_of_the_publish_workflow_declares_no_input`. A `publish` job that
  loses the release-body step fails
  `test_the_publish_job_writes_the_release_body_before_it_publishes`. A reader that returns
  the whole section fails `test_the_release_body_of_this_repository_stands_below_the_provider_limit`,
  a `named_part` that keeps the entry list fails
  `test_the_named_part_holds_no_entry_of_the_entry_list`, a link that names the default
  branch fails `test_the_link_names_the_changelog_at_the_tag_of_the_release`, a
  `body_fault` that reads no limit fails three cases, a substring match of the
  breaking-change heading fails
  `test_the_named_part_reader_passes_over_the_heading_named_inside_a_paragraph` and the case
  below it, and a whole-line match that reads the code fence not at all fails
  `test_the_named_part_reader_passes_over_the_heading_quoted_in_a_code_block` alone. **One defect of the recovered work
  reached the repair, and `pyright` found it before a run did.** `main` read the module
  docstring for the description of its argument parser, and **`python -OO` sets `__doc__` to
  None on every module**, so the command raised `AttributeError: 'NoneType' object has no
  attribute 'splitlines'` before it read one argument. The case came first and it failed on
  that message. `DESCRIPTION` is now a literal of the module, and
  `test_the_module_runs_where_the_interpreter_strips_every_docstring` holds the reader
  against `python -OO`. #513 records the same pattern at `tests/mutation_cover.py:211` and
  `tests/mutation_sweep.py:520`, which this round leaves alone. **The second reported
  `pyright` diagnostic does not reproduce.** `tests/release_body.py:38` imports
  `tests.version_gate`, which `tests/release_verification.py:47` imports in the same form,
  and `pyright` reports no diagnostic against either file from the repository root or from
  `tests/`. **A workflow step that never runs cannot fail**, and no case here starts the
  publish workflow, because a run of it would publish. **No dry run has run.** The
  `testpypi` environment exists at the provider, it holds no protection rule and it carries
  zero deployments, and no agent reads the TestPyPI publisher page. An absent publisher
  fails the index at `invalid-publisher`, the upload sends no artifact, and the literal
  repository URL keeps the job away from PyPI whatever the publisher state is. The first dry
  run is the measurement, and this round started none. `python -m tests.release_verification
  --dist dist` ran on this host against a real build and reported
  `release check: PASSED. The release is ready to publish.`, with 1809 cases collected and
  `1532 passed, 143 skipped, 134 xfailed`. #512 records the stale step 1 of
  `.claude/skills/release/SKILL.md`, which still names `pyproject.toml` as the version
  declaration that #67 removed, and this round leaves it alone. No file under `ja4plus/`
  changes and no fingerprint moves. The whole gate ran on this host. The conformance suite
  reports 1532 passed, 143 skipped and 134 xfailed, which are the three counts round 189
  reports. The unit suite reports 3990 passed, 4 skipped and 8 xfailed, and
  `pytest tests/ -m installed_wheel` reports 43 passed. **Coverage holds at 94%**, with 273
  misses of 4292 statements, which is the reading round 143 records. `mypy --strict` finds
  no issue in 31 source files, and `ruff check` and `ruff format --check` pass on 214 files.

- **The built wheel carries the mapping file and the `py.typed` marker, and it carries no test,
  example or documentation file** (#69). Round 189. `FR-release-10` and `FR-release-11` state
  the two requirements, and new file `tests/test_packaging.py` holds nine cases against the
  built wheel. **#455 already repaired the wheel these cases read**, so this round measures a
  state that holds and it changes no packaging rule. A read of 2026-08-10 reports 39 entries
  and 155900 bytes, and #455 reports the same entry count. **The value of a case here is the
  direction it fails in**, so four mutation cases prove both directions on a copy of the
  wheel: a copy without `ja4plus/py.typed`, a copy without `ja4plus/data/ja4plus-mapping.csv`,
  a copy that gains one entry under `tests/`, and an archive that lists no entry at all.
  **An aggregate over an empty set passes**, so `packaging_faults` reads the entry count
  before it reads the exclusion rule, and the floor stands at 30 entries. **A mutation writes
  a copy and it edits no byte of the built wheel**, which `test_the_mutation_leaves_the_built_wheel_unchanged`
  measures by digest. **A second read of 2026-08-10 states which mechanism ships each required
  entry, and it corrects a plausible reading.** With `[tool.setuptools.package-data]` cut to
  `ja4plus = ["data/*.csv"]` and the exclusion list cut to `["examples", "assets", "assets.*"]`,
  the build still listed `ja4plus/py.typed`. `include-package-data` is true by default and the
  file finder of `setuptools-scm` reports every tracked file, so a tracked file below the
  package ships whatever the package-data list holds. That weakened build listed 376 entries
  and 337 of them lay under `tests/`, `examples/` and `docs/`, and the excluded-tree case
  failed with `the wheel carries 337 of its 376 entries under ['tests/', 'examples/',
  'docs/']`. The measurement restored `pyproject.toml`, and `git status` reported the file
  unchanged after the restore. **This round repeats one reading of that file for the mapping
  file and one for the documentation tree**, because `FR-release-10` and `FR-release-11` each
  name them beside another entry and a case reads a whole requirement. **It repeats no other
  reading of `tests/test_installed_wheel.py`**, which holds the assets tree, the top-level
  name and the whole payload; the new file imports `build_artifacts` and `wheel_entry_names`
  from it. **The user ruled on 2026-08-10 that the project holds
  `Development Status :: 3 - Alpha` until the maintainer tags version 1.0.0.** The classifier
  is a promise about the interface, and the release commit of 1.0.0 makes that promise true.
  `FR-release-12` therefore stays open, and this round changes no line of `pyproject.toml`.
  **The ruling declines the third acceptance criterion of #69**, so this round builds no part
  of it. `docs/specs/features/09-release.md` gains two sections, three edge cases and two
  ticked criteria. No file under `ja4plus/` changes and no fingerprint moves. The unit suite
  reports 3950 passed, 4 skipped and 8 xfailed, the conformance suite reports 1532 passed,
  143 skipped and 134 xfailed, and the `installed_wheel` marker reports 43 passed. Coverage
  holds at 94% with 4292 statements and 273 misses.

- **The divergence register records the JA4 ALPN ruling** (#522). Round 195. **The user
  ruled on 2026-08-10 that the form of `ja4plus` stands.** A first ALPN value that is not
  alphanumeric writes `99`, and a first ALPN value of one byte writes `hh`. The conformance
  audit of the same date named this the one condition where `ja4plus` matches no FoxIO
  implementation. **The two references disagree with each other**, and each one reads its
  own tooling rather than the packet. `ja4plus` reads the packet bytes, and it writes `99`
  or `hh`. FoxIO Python writes `U+FFFD`, which is a replacement character that no packet
  byte holds. FoxIO Rust writes `h9`, which is the escape text of `tshark`. **A match with
  either reference copies an artifact of that reference tool into the fingerprint**, and
  the user declines that. **No FoxIO reading is available to adopt here**, so the new row
  states the ruling rather than a value to adopt. #141 holds the measurement of the
  disputed inputs and #162 records the readings of 2026-08-07, and the two rows those
  issues wrote stay as they are. **This round moves no fingerprint and it repairs no
  defect.** New file `tests/test_alpn_ruling_register.py` holds eight cases, and seven of
  them failed before the row landed. **Four mutations prove that the cases bite.** A row
  that drops the ruling reports ``AssertionError: the ruling row holds no 'the form of
  `ja4plus` stands'``. A row that gives FoxIO Rust the value `hh` reports
  ``AssertionError: the sentence that names FoxIO Rust states no value `h9` ``. A row that
  renames the item reports `AssertionError: the divergence register holds no row named
  'The JA4 ALPN form that matches no FoxIO implementation'`. A row that moves the date out
  of the ruling sentence into the sentence after it reports `AssertionError: the sentence
  that states the ruling names no date 2026-08-10`. **The self-review found that fourth
  reading, because the ruling sentence closed its bold mark after the period and the reader
  therefore read it together with the sentence after it.** The row now closes the bold mark
  before the period, so the reader holds the date against the ruling alone. The run
  restored each mutation, and `git diff --stat` then reported one insertion. **A floor
  refuses a reader that found no row**, because an aggregate over an empty set passes.
  `MINIMUM_REGISTER_ROWS` reads 30, which is the row count before this round. **The sixteen entries
  of `tests/foxio_deviations.json` that name #162 stand**, and one case reads that count.
  The deviation register holds 134 keys before and after, and the conformance suite reports
  1532 passed, 143 skipped and 134 xfailed before and after. **No file under `ja4plus/`
  changes.** The unit suite reports 4076 passed, 6 skipped and 8 xfailed, and the eight new
  cases stand among them. **All six skips read the platform or the host**: two name the
  Linux cache convention, three name the `AF_PACKET` sockets of Linux, and one names the
  capture privilege of this account. Coverage holds at 94% with 4316 statements and 273
  misses.

- **The divergence register carries the FoxIO License 1.1 contradiction** (#466). Round 182.
  **Three FoxIO records at the pinned commit
  `27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8` name a different set of methods.**
  `License FAQ.md:5` names twelve, the FoxIO `README.md:293` names nine, and `LICENSE:3`
  names thirteen. `LICENSE:3` spells the scanner `JA4SScan`, and it names a `JA4E` that
  neither other record names. **This round read all three lines again**, from a checkout
  outside this repository, because #388 measured them on 2026-08-09. All three counts
  hold. **No statement of equality with FoxIO's list can be true**, so the subset wording
  of `README.md` stands and the file does not change. **The user ruled on 2026-08-10.**
  The register carries the record, because a measurement that lives only in a closed issue
  is a measurement the next reader repeats. **This is a candidate reference defect outside
  the two shapes `.claude/rules/conformance.md` declines**, because it moves no
  fingerprint. That rule sends such a case to the user. **The register quotes each
  FoxIO line verbatim**, because `.claude/rules/ste.md` bars a rewording of text copied
  from the FoxIO material. **A second row records `JA4Scan` as not implemented, with no
  decision taken.** That is the true state, and the row writes no reason for a decline
  because no round holds one. **JA4TScan keeps its existing entry** under `Non-goals`.
  `README.md:42` states that it sends crafted packets, so it reaches a network the
  operator did not capture. That decision is unrelated to the license. New file
  `tests/test_foxio_license_register.py` holds seven cases against the two rows, and all
  seven failed before the rows landed. **A floor refuses a reader that found no row**,
  because an aggregate over an empty set passes. One case bars a decline phrase from the
  `JA4Scan` row, so a later writer cannot turn a recorded absence into a recorded
  decision. No file under `ja4plus/` changes and no fingerprint moves.

- **A change set that records no round fails a case** (#429). Round 156. New file
  `tests/test_round_entry_existence.py` reads the change set of the branch and requires one
  new round entry in `CHANGELOG.md` and one new Changelog row in `docs/specs/spec.md`. The
  three cases of `tests/test_changelog_round_agreement.py` hold the two records against
  each other, and **two absent records agree**, so all three passed the change set of #412:
  eleven sweeps, two repairs, a new test file, no entry and no row. The project manager
  read the diff at the merge gate and caught it, and that is not a check. **The reference
  point is the merge base of `HEAD` and the integration branch**, which `git merge-base`
  reads against `origin/dev` and then `dev`. The change set joins two readings:
  `git diff --name-only <merge base>`, which reports an uncommitted change to a tracked
  file, and `git ls-files --others --exclude-standard`, which reports the new file that
  #412 shipped. A change set of `CHANGELOG.md` and `docs/specs/spec.md` alone demands no
  entry, because the round assignment of the project manager edits those two files alone.
  **The case counts an unassigned entry and a numbered entry alike**, because the project
  manager assigns the number at the batch gate on one batch and hands the number to the
  worker on another, and a case that demanded `TBD` would fail on the second. **Where the
  change set cannot be read, the case skips and the reason names the state.** A shallow
  clone carries no `origin/dev` ref, and the `actions/checkout` step of
  `.github/workflows/test.yml` makes such a clone, so the case skips on the GitHub runner
  and runs on the local gate of a worker. #438 owns the ref the runner needs. **The case
  was proved in both directions on this repository.** With this entry absent it reported
  `the change set holds these paths outside the two records: tests/test_round_entry_existence.py. CHANGELOG.md holds 68 round entries against 68 at the reference commit`,
  and with this entry and its row present it passed. **One case reads the change set of
  #412 itself.** It reads commit `46aa502` against its parent and reports
  `the change set holds these paths outside the two records: .claude/rules/conformance.md, docs/mutation_reports/412-utils.json, docs/mutation_settlements/412-utils.json and 3 more. CHANGELOG.md holds 64 round entries against 64 at the reference commit`,
  so the new case fails the change set the whole unit gate passed. Thirteen more cases build
  a scratch repository with `git init` and prove the same pair over a committed change, an
  uncommitted change, an entry that reaches one record alone, a change set of each record
  alone, a file an ignore rule covers, a repository that holds no integration branch and a
  directory that holds no repository.
  **A case here cannot test that an entry is true**, only that one exists. Three more
  limits reach the docstring of the module, and the widest one is that the count reads the
  whole branch, so an integration branch whose members each recorded a round satisfies a
  member that recorded none. No file under `ja4plus/` changes, no fingerprint moves, and
  the register holds 134 keys against 134 xfailed.
- **The package states a measured packet throughput** (#415). Round 151. New file
  `tests/throughput_run.py` feeds one `Processor` a stated packet run in an interpreter of
  its own. It writes one JSON object, and the object holds `packets`, `connections`,
  `elapsed_seconds`, `packets_per_second`, `fingerprints`, `python_version`, `platform`
  and `commit`. New file `tests/test_throughput.py` reads that object. New page
  `docs/performance.md` publishes the measurements, and `mkdocs.yml` lists it.
  **The clock covers `process_packet` and nothing else.** The traffic build and the
  capture parse sit outside it, so the rate reads this package and not scapy.
  **The synthetic run reads 1000000 packets across 100000 connections at 2006 packets for
  each second.** It took 498.39 seconds and produced 400000 fingerprints. The host is this
  laptop, `macOS-26.6.1-arm64-arm-64bit-Mach-O`, Python 3.14.3, commit `be91cc4`. The run
  ran beside a mutation sweep, and the load average read 8.88 before it and 12.78 after it.
  Read the rate as a lower bound. **The capture run reads all 38 captures on both hosts.**
  The two agree on the result and differ on the time. Each read 9062 packets and produced
  777 fingerprints, at 1857 packets for each second on `bigboy` and 2183 on this laptop.
  **The one-million-packet synthetic run has one host only.** `bigboy` is shared, it
  carries an Elasticsearch node, and #410 already spent a memory ceiling run there. The
  project manager therefore gave it the capture run alone. `docs/performance.md` states
  that gap and its reason, and no Linux figure for the synthetic run exists.
  **The measurement carries three controls, and #415 proved each one able to fail.** A
  timing case that measures the wrong thing reads as a fast package. The packet count
  control fails when the run feeds half the packets. The work control fails when the clock
  reads a constant rather than the traffic. The result control fails when the run counts no
  fingerprint, because a processor that produces nothing reads the highest rate of all.
  Each defect turned its own control red on `bigboy`, and the restored file turned it green.
  **The issue names the manifest as a premise, and the count contradicts the doubt.**
  `tests/foxio_vector_manifest.json` holds the same 38 names the directory holds, so the
  manifest is complete and the capture set is every file under `tests/foxio_vectors/`.
  **This entry sets no target and adds no job.** `Non-goals` states that wire-speed
  performance is out of scope, `grep -rn "packets_per_second" .github/workflows/` finds
  nothing, and `test_no_workflow_names_the_rate_field` holds that. **The measurement
  becomes no floor**, because a floor derived from it cannot detect a fault in it.
  **Two statements about throughput are not checkable, and the page marks each one.** It
  reports neither as true. No check tells a slow package from a slow host, and no check
  states whether a rate is adequate. No file under `ja4plus/` changes and no fingerprint
  moves.
- **The granted Linux host measured the gates for the first time** (#410). Round 149.
  The host is `bigboy`, Ubuntu 24.10, kernel `6.11.0-29-generic`, 56 cores, 137 GiB and
  `python3.12` only. It holds a checkout at `/home/e/ja4plus-verify`, which
  `.issue-flow.json` recorded nowhere, and the run created
  `/home/e/ja4plus-verify/.venv` on `Python 3.12.7`. The checkout held
  `3991712f08fbb11996fad69a3b457150d585463b`, the head of
  `epic/406-pre-release-validation`. #410 holds every transcript verbatim.
  **The gates report no failure.** The unit suite reads
  `2547 passed, 3 skipped, 1825 deselected, 8 xfailed, 16 warnings in 393.15s (0:06:33)`.
  Coverage reads 94 percent against the `COVERAGE_FLOOR` of 70. The conformance suite reads
  `1532 passed, 143 skipped, 2574 deselected, 134 xfailed, 1 warning in 16.21s` against
  the 134 keys of `tests/foxio_deviations.json`, which matches the premise the issue
  states. `ruff check` reads `All checks passed!`, `ruff format --check` reads
  `183 files already formatted`, and `mypy --strict ja4plus/` reads
  `Success: no issues found in 31 source files`. The fuzz job reads `127 passed`.
  `TestTheStatedMemoryCeiling` reads `4 passed`, and
  `tests/memory_ceiling_run.py --packets 30000 --connections 3000 --bound 0` writes
  `peak_mib` 115.37 against the stated 512 MiB ceiling.
  **The installed-wheel marker took 71.56 s on Linux against the 23 s #408 measured on
  macOS.** That case builds an artifact and installs it, so its cost follows the host.
  **The caveat binds every measurement above.** The host verifies a Linux code path. It
  predicts no `ubuntu-latest` result, because the runner holds another kernel, another
  processor count, another memory size and another Python version. The host measures
  `python3.12` alone, so the 3.9, the 3.10, the 3.11 and the 3.13 rows of the matrix get
  no measurement here. **Three statements of #410 are not checkable, and each names its
  reason.** No check confirms that a transcript came from that host. No check confirms
  that no load generator ran. No check turns a Linux pass into an `ubuntu-latest`
  prediction. `docs/specs/features/11-pre-release-validation.md` states the caveat, states
  the version gap, and settles the open question about the checkout path. **This entry
  adds no continuous-integration job.** **No file under `ja4plus/` changes, no file under
  `tests/foxio_vectors/` changes, and no fingerprint moves.**
- **One case fingerprints a capture from the installed source distribution** (#409).
  Round 148. `tests/test_installed_wheel.py` gains nine cases, and no new file appears.
  #408 wrote four functions that take the artifact as a parameter: the build, the
  clean-environment creation, the probe run and the comparison. This entry passes the
  source distribution to the same four. The run repeats the three paths of #408 against
  that artifact.
  - `ja4plus --version`.
  - `ja4plus analyze --format json`.
  - One script that imports `ja4plus` and drives a `Processor`.

  **`pip install <the sdist>` must build the source distribution and not resolve a
  wheel.** A run that resolves a wheel measures the artifact of #408 again and reports a
  pass. The install passes `--no-binary ja4plus`, and
  `test_pip_built_the_package_from_the_source_distribution` reads the recorded output for
  three facts.
  - `pip` names the source distribution as the input.
  - `pip` writes `Building wheel for ja4plus`.
  - `pip` writes no `Downloading ja4plus-<version>.whl` and no
    `Using cached ja4plus-<version>.whl`.

  **The option alone does not settle it.** The pip documentation states "Do not download
  binary packages. Cached binary packages may still be used." A mutation that installs
  `artifacts["wheel"]` proved the case fails:
  `AssertionError: pip read another input than .../ja4plus-0.6.0.tar.gz`. **The mapping
  file is the likeliest failure**, so two cases read it. One compares the byte count of
  `ja4plus/data/ja4plus-mapping.csv` in the clean environment against the byte count in
  the repository. One looks a named fingerprint up, because a present file is not a read
  file. **The control case is not optional.** It removes the mapping file from a second
  clean environment. It reads one probe twice: `70 True` before the removal, and
  `0 False` after it.

  **The evidence contradicts one premise of #409, and this entry works around it.** #409
  states that a package-data rule carries the mapping file. A mutation that removed
  `data/*.csv` from `[tool.setuptools.package-data]` still shipped the file in both
  artifacts. A mutation that added `[tool.setuptools.exclude-package-data]` shipped it
  too. `include-package-data` defaults to true for a `pyproject.toml` project, and the
  `setuptools-scm` file finder lists every tracked file. A second rule therefore carries
  the same file. Only `include-package-data = false` beside the removal dropped it, and
  both cases then failed live. **The source distribution carries the test material.** It
  lists 396 members, and `tests/foxio_deviations.json` is one of them.
  `test_the_source_distribution_lists_the_deviation_register` reads that listing.
  `tests/test_installed_wheel_selection.py` raises `EXPECTED_CASE_COUNT` from 7 to 16.
  **The marked run costs about 26 s on macOS with a warm `pip` cache**, against about
  23 s for the wheel alone. Two more clean environments install the artifact, and that is
  the whole difference. This entry changes no file under `ja4plus/` and it moves no
  fingerprint.
  Verified against: https://pip.pypa.io/en/stable/cli/pip_install/ and
  https://build.pypa.io/en/stable/reference/cli.html (retrieved 2026-08-09).
- **One case fingerprints a capture from the installed wheel** (#408). Round 146. New
  file `tests/test_installed_wheel.py`, and the new `installed_wheel` marker in
  `pyproject.toml`. The case builds both artifacts with `python -m build`, and it installs
  the wheel into a clean environment. It reads three paths from that environment:
  `ja4plus --version`, `ja4plus analyze --format json`, and one script that imports
  `ja4plus` and drives a `Processor`. The output of the last two equals the output of the
  source tree, byte for byte. **A run that resolves the working copy proves nothing.**
  Every other job of `.github/workflows/test.yml` installs with `pip install -e ".[dev]"`,
  which puts the source tree on the import path. A case that only imports `ja4plus`
  therefore measures the checkout. This case reads `ja4plus.__file__` of the clean
  environment. It fails when that path is not below the `site-packages` directory of that
  environment.
  **A check that cannot fail measures nothing**, so
  `test_the_import_check_fails_for_the_source_tree` holds the same check against the
  interpreter that runs the suite and asserts that it rejects that path. **The control
  case is not optional**, because the byte-for-byte comparison passes on any wheel that
  imports. It removes `ja4plus/data/ja4plus-mapping.csv` from a second clean environment
  and reads one probe twice: `70 True` before the removal, and `0 False` after it.
  `.github/workflows/test.yml` gains the `installed-wheel` job, which names the marker, so
  a failure is visible without a log search. **That job is the only runner of the marker.**
  New file `tests/conftest.py` deselects the marker from a run that does not name it, and
  the `conformance` job holds the same relation to `spec_validation`. The unit gate
  therefore builds no wheel and reaches no index. **A `-m` expression on the command line
  replaces the one in `addopts`, so `addopts` cannot hold that rule.** A measurement of
  2026-08-09 proved it: with `addopts = "-m 'not installed_wheel'"` and the gate command
  `-m "not spec_validation"`, `pytest --collect-only` still collected all seven cases. New
  file `tests/test_installed_wheel_selection.py` holds the rule against three commands, so
  a rename of the marker fails a case rather than removing the wheel cases from the gate
  in silence. **`build` joins the `dev` extra**, because the dedicated job and a local run
  each need `python -m build`. #409 installs the source distribution. The build,
  the environment creation and the comparison each take the artifact as a parameter, so
  #409 passes another artifact to the same three functions. **The case costs wall-clock
  time on every gate run.** Four consecutive runs on macOS with a warm `pip` cache
  measured 40.39 s, 24.25 s, 24.40 s and 22.22 s, so the settled figure is about 23 s. A
  runner starts with a cold `pip` cache and takes longer. This entry changes no file under
  `ja4plus/` and it moves no fingerprint.
- **Every sweep candidate of the twelve fingerprinter modules is settled** (#413).
  Round 154. New files `docs/mutation_reports/413-fingerprinters.json` and
  `docs/mutation_settlements/413-fingerprinters.json`. Twelve single-module sweeps read
  `ja4plus/fingerprinters/` with `--max-per-module 0`, one for each module, over **1569
  mutations**: `ja4ssh.py` 265, `ja4l.py` 239, `ja4.py` 203, `ja4d6.py` 194, `ja4h.py` 169,
  `ja4s.py` 134, `ja4x.py` 130, `ja4d.py` 128, `ja4ts.py` 56, `ja4t.py` 31, `base.py` 11 and
  `__init__.py` 9. The sweeps killed 891 mutations, 675 survived and 3 passed the time
  limit. The union of the twelve candidate sets is **394 candidates**, and the record
  settles every one with the verdict `correct` and the reason. **No file under `ja4plus/`
  changes**, because `CLAUDE.md` rule 1 binds every change there to a vector.
  **The scope is the minimal cover.** The rule "name every test file that reads the module"
  measured **43.86 hours** for this module group, eleven times the four-hour ceiling, and
  the cover measured **0.69 hours** against 1569 mutations. The three limits of #412 hold
  here without change, and the record states them under its `scope` key.
  **The default coverage core of Python 3.14 records almost no test context.** A minimal
  cover reads a run that tags each line with the case that ran it, and `coverage` 7.15.4
  selects the `sysmon` core on Python 3.14.3. One whole-suite run over 4112 passing cases
  recorded **294 contexts over 74 test files**, where the same run under
  `COVERAGE_CORE=ctrace` recorded one context for each case and raised the reader set of
  this module group from 47 test files to 95. **A cover built on the first run names too few
  test files**, so the record states the command that produces correct data.
  **94 of the 675 surviving mutations sit inside a type annotation, and no case can ever
  fail for one.** Every module of `ja4plus/fingerprinters/` carries
  `from __future__ import annotations`, so Python holds each annotation as a string and
  evaluates none of them. The sweep already skips a docstring and a logger argument for the
  same reason, and #431 records the finding.
  **`ja4plus/fingerprinters/__init__.py` reported 9 survived of 9, and the record states the
  reason rather than a new case.** The module holds nine export names and no case reads
  `__all__`, so no name is measured. The nine survivors are correct as they stand.
  **Three mutations of `ja4plus/fingerprinters/ja4x.py` make a record scan run with no
  progress**, at line 243 and twice at line 284, and each run stopped at the 180-second
  limit #412 added. A run that never finished measured nothing, so each carries the status
  `timeout` and the candidate list over-reports rather than under-reports.
  **Eight candidates cannot fail**, because the unmutated suite state reports them as
  xfailed: seven of `tests/test_ja4_alpn.py` and one of `tests/test_ja4h_spec.py`. No
  candidate is skipped. **No fingerprint moves.**
- **Every sweep candidate of the seven interface modules is settled** (#414). Round 155.
  New files `docs/mutation_reports/414-interface.json`,
  `docs/mutation_settlements/414-interface.json` and
  `tests/test_settlement_procedure.py`. Seven single-module sweeps read the seven Python modules of the top directory of the package, which `tests/mutation_sweep.py --module 'ja4plus/*.py'` selects with `Path.glob`,
  with `--max-per-module 0`, over **556 mutations**:
  `cli.py` 226, `watch.py` 97, `ja4db.py` 68, `output.py` 68, `processor.py` 54,
  `__init__.py` 32 and `types.py` 11. **The cost was measured before the run and not
  estimated.** The minimal cover of each module, timed as a whole `pytest` command, gives a
  product of **1.27 hours** against the four-hour ceiling, so the stop condition of
  Amendment 3 did not fire. The seven runs took 4188.7 s and reported **340 killed, 279
  survived, 4 timeout and 0 unusable**. The candidate sets hold 307 rows over the seven
  modules and **236 distinct cases**, which is the union the settlement record holds.
  **Do not compare 236 against the 976 of #206 or the 205 of #412**; the three count
  different sets. **Coverage with one context for each case splits the 307 rows**: 301 run
  no mutated line of their module inside a function body, and 6 run one. Each of the 6 was
  proved live with `inspect.getsource` in both directions, and **two of them are repairs**.
  `tests/test_documentation_samples.py` asserted the type of the error a `raises` sample
  block produces and never the line it came from, so the mutation `not in` -> `in` at
  `ja4plus/types.py:74` moved the raise from the second line of
  `docs/api_reference.md:284` to the first, kept the type `KeyError`, and left the case
  green. The harness now reads the line the error came from, so a sample whose earlier line
  raises fails. `tests/test_db_offline.py::TestTheConstructorRefusesAnAmbiguousCall::test_a_value_that_is_no_bool_raises_type_error`
  read the type of the error and no message, so the mutation of the message at
  `ja4plus/ja4db.py:294` changed nothing it compared. **The first repair was itself unable
  to fail**: `pytest.raises(match=...)` searches rather than compares, and
  `allow_remote takes True or False_mutated` holds the unanchored pattern, so the mutation
  still passed. The pattern now carries both anchors, and the mutation fails all four
  parameters. **The census assertion is proved in both readings**: the census names 236
  candidates of sweep `414-interface`, and one row removed from the record makes it name
  that candidate as unclaimed. **`FR-pre-release-validation-23` is split.** It stated a
  procedure a worker follows, no check could test it, and the list of statements the
  document declares uncheckable did not name it. The artefact of the procedure keeps a
  check, and `FR-pre-release-validation-23` now states it: a `repaired` verdict names a
  case the suite collects, which `tests/test_settlement_procedure.py` reads. The procedure
  itself becomes `FR-pre-release-validation-23a` and joins the uncheckable list as its
  third entry, because no case observes a worker. **The condition is necessary and not
  sufficient**, and both the requirement and the file say so. **The cover rule holds a
  defect this round records and does not repair.** It drops the lines the import runs, and
  95 of the 279 survivors sit on such a line. `ja4plus/__init__.py` measures the cost: the
  cover the rule builds is `tests/test_parity.py` at 1 killed and 31 survived, while the
  same 32 mutations against `tests/test_public_interface.py` read 25 killed and 7 survived,
  so 24 survivors are over-reported. #433 carries it. **`tests/test_cli.py` runs all 27
  reachable mutation lines of `ja4plus/output.py` on its own**, so the cover of that module
  holds it alone and no case of `tests/test_output_schema.py` or of
  `tests/test_cli_output_option.py` is measured against that module. A case the cover drops
  is unmeasured and not clean, and the record states it. No file under `ja4plus/` changes,
  no file under `tests/foxio_vectors/` changes, and no fingerprint moves.
- **Every sweep candidate of the eleven protocol parsing modules is settled** (#412).
  Round 153. New files `docs/mutation_reports/412-utils.json` and
  `docs/mutation_settlements/412-utils.json`. Eleven single-module sweeps read
  `ja4plus/utils/` with `--max-per-module 0`, one for each module, over **1420 mutations**:
  `tls_utils.py` 335, `quic_utils.py` 315, `ssh_utils.py` 252, `x509_utils.py` 173,
  `http_utils.py` 103, `tcp_stream.py` 80, `tcp_options.py` 63, `state_table.py` 55,
  `packet_utils.py` 35, `loopback.py` 5 and `tunnels.py` 4. `ja4plus/utils/__init__.py`
  holds no expression a mutation can change. The union of the eleven candidate sets is
  **205 candidates**, and the record settles every one: **203 read `correct` with the
  reason and 2 read `repaired` with the case**.
  **The scope is the minimal cover, and the user ruled it on 2026-08-09.** The rule "name
  every test file that reads the module" measured **32.18 hours**, eight times the
  four-hour ceiling, so the stop condition fired and no sweep started until the ruling
  arrived. The minimal cover is the smallest test-file set that still runs every mutation
  line of the module, and it measures **0.52 hours** for the same 1420 mutations.
  **Three limits hold wherever that result is read.** Every mutation keeps a reader, so a
  mutation that no case kills is still found and the surviving-mutation signal is
  preserved. The cover is conservative in the safe direction: a test file it drops might
  have killed a mutation, so it **over-reports survivors and never under-reports them**.
  The candidate set shrinks, 97 cases for `quic_utils.py` against 2268 under the wider
  rule, and **a case the cover drops stays unmeasured against that module** rather than
  measured clean. The record holds the cover of each module under its `scope` key.
  **Two cases are repaired.** `ja4plus/utils/tunnels.py:27` held three module-name strings
  that no case read: `tests/test_tunnels.py` asserted `startswith("scapy.")` alone, so a
  wrong module name left it green, and a new case names the three modules as literals.
  `ja4plus/utils/loopback.py:23` held the address family value 30, and
  `tests/test_loopback_link_type.py` measured nothing for it on Darwin, because scapy binds
  `socket.AF_INET6` itself and that value is 30 there. **The case was vacuous on this host
  and would have failed on Linux**, and it now asserts that `ja4plus` wrote the bind.
  **One mutation can turn a loop bound into a loop that never ends, and the sweep had no
  time limit.** `ja4plus/utils/ssh_utils.py:284` holds that bound: the sweep reads
  `while position < len(payload)` as `while position <= len(payload)`, and
  `SSHMessageTracker.process_payload` then loops with no progress. The sweep stopped for
  good three times before the cause was read from the mutated file.
  `tests/mutation_sweep.py` gains `--timeout`, and a run that passes the limit records the
  status `timeout` and the sweep continues. **A mutation that times out is not a
  survivor**, because a run that never finished measured nothing. The limit is off by
  default. New file `tests/test_mutation_sweep_timeout.py` holds six cases. Seven mutations
  of this module set reached the limit: three of `tls_utils.py`, two of `ssh_utils.py`, one
  of `state_table.py` and one of `x509_utils.py`.
  **A criterion that reads "0 unsettled candidates" passes on an empty directory**, so a
  settlement issue must prove its census assertion is not vacuous.
  `tests/test_mutation_census.py` gains `TestTheRecordsOfThisRepository`, which states two
  readings: the census names at least one candidate, and it names an unclaimed candidate
  when one row leaves the record. `.claude/rules/conformance.md` records the `timeout`
  status, how to build a minimal cover from a measurement, and the non-vacuity rule.
  **No file under `ja4plus/` changes and no fingerprint moves.**
- **The sweep report names the commit it read, and a census counts the open candidates**
  (#411). Round 147. `tests/mutation_sweep.py` writes a `commit` key and a `Commit` row,
  read from `git rev-parse HEAD` before the first mutation lands.
  `FR-pre-release-validation-17` asks for it, and the report of 2026-08-07 states no
  commit. New file `tests/mutation_census.py` reads every `*.json` report of
  `docs/mutation_reports/`, counts the candidates of each test file, and reads every
  `*.json` record of `docs/mutation_settlements/`. **It opens no Markdown file**, because a
  Markdown report is one page and a count taken from its lines counts the page layout.
  **The census groups by test file and not by module**, because
  `tests/mutation_sweep.py:593` builds one flat candidate list over every swept module and
  no module owns a candidate. **The whole-package sweep is partitioned across #412, #413
  and #414.** `--dry-run --max-per-module 0` reads 3545 mutations over 31 modules, one
  suite run takes 72.75 seconds, and the product is 71.6 hours on one host.
  `.claude/rules/conformance.md` stated about 17 seconds, and it now carries the measured
  number and its date. **The union of the per-module sweeps is larger than the candidate
  set of one whole-package sweep, and the union is the correct input for settlement.**
  **`git ls-files 'ja4plus/**/*.py'` lists 24 files where the package holds 31**, because
  git reads `**` in a pathspec as one or more directories.
  `FR-pre-release-validation-16` now names `git ls-files 'ja4plus/*.py' 'ja4plus/*/*.py'`,
  and new file `tests/test_mutation_sweep_module_list.py` fails when the module list one
  sweep reads stops matching the tracked Python files of the package. **No file under
  `ja4plus/` changes and no fingerprint moves.**
- **The specification records Epic 11, pre-release validation** (#407). Round 145. New
  file `docs/specs/features/11-pre-release-validation.md`. It states 33 requirements, and
  every sub-issue of #406 quotes one. **The epic measures four statements that version
  1.0.0 makes and that nothing checks today.** No case runs the shipped package. Every
  Linux result comes from a continuous-integration runner. The sweep leaves 974 of its
  976 candidates unsettled. The package states no throughput. **The epic publishes
  nothing. It sets no throughput target, and it moves no fingerprint.**
  `docs/specs/spec.md` gains the feature entry, the `Feature map` row, the `Epics`
  section, both `Issue map` tables and five `Terms` rows. **The file number equals the
  epic number.** Epic 10 (#194) holds no feature document, so `features/10-*.md` does not
  exist and the sequence loses no file.
  `Terms` gains `mutation`, `sweep`, `candidate`, `clean environment` and `throughput`.
  **A count of the table read 67 rows, and the table held none of the five under any
  spelling.** No row of this round therefore rotates a synonym of an existing row. New
  file `tests/test_specification_terms.py` fails a term that two rows carry, and fails a
  row that bars no synonym. A reader who scrolls a 72-row table sees neither by eye.
  **The evidence contradicts two premises of the epic, and the feature document records
  both rather than a repair.** `tests/mutation_sweep.py:396` groups the
  `candidates` key of the report by test file and not by module. A candidate is a case
  that survived every mutation of every swept module, so no module owns one. The
  per-module census that #411 states therefore reads one sweep for each module group. The
  report of 2026-08-07 also holds a `Date` field and no commit field, so
  `FR-pre-release-validation-17` asks #411 to add one. This entry changes no file under
  `ja4plus/`.
- **The documentation site publishes to GitHub Pages, and this file holds the release
  notes of version 1.0.0** (#66). Round 142. New file `.github/workflows/docs.yml`. It
  fires on a push to `master`, which is the live branch, and a promotion from `dev` to
  `master` is a step the user approves. **The workflow builds nothing of its own.**
  `.github/workflows/docs-build.yml` already installs the committed `docs` pins into an
  empty environment and runs `mkdocs build --strict`, and a second recipe for one site
  drifts apart from the first in silence. That job gains a `workflow_call` trigger and one
  conditional step, so the publish workflow calls it and deploys the artifact it uploads.
  The input is absent on a `push` trigger and on a `pull_request` trigger, so a pull
  request uploads nothing. No pin and no build step changes, and #391 keeps both.
  **This repository holds no GitHub Pages site, and no run has ever deployed.**
  `gh api repos/Crank-Git/ja4plus` reports `has_pages: false`. The user decides whether to
  turn Pages on, because that change publishes a public website. The first job therefore
  reads `GET /repos/{owner}/{repo}/pages` and names the setting in the failure: a 404
  reports that the site is absent, a `build_type` other than `workflow` reports the wrong
  source, and any other status reports the status it read. **The deployment stays
  unverified until the user changes the setting**, and no case here claims otherwise.
  **The release notes name every breaking change the record holds**: thirteen interface
  changes and eight fingerprints that move. New file `tests/test_release_notes.py` holds
  the two tables against the `**BREAKING` entries of this file, against
  `docs/migration-0.6-to-1.0.md`, and against the Changelog table of `docs/specs/spec.md`.
  **The self-review then found a citation the first form of that file could not read.**
  The migration page cites one change under `Round 122` and names #364 beside #59, and
  round 123 is the row that records #364. A case that compared the two `Record` cells
  passed, because both files held one error. The case now reads the Changelog table, which
  is the authority both files copy, and #401 holds the repair of the page. Six mutations
  prove the cases discriminate, and each was restored. New file
  `tests/test_documentation_publish.py` reads the two workflows. `actionlint` 1.7.7 reports
  no finding on either one. No file under `ja4plus/` changes and no fingerprint moves.

- **Every code sample and every example script runs in continuous integration** (#63).
  Round 138. Nothing ran a sample before this round, so a sample that stopped working
  stopped working in silence. That is the shape this project records seventeen times: a
  comparison that never runs reads as a comparison that passes. **The reader finds 157
  fenced blocks across `README.md` and `docs/`, and a second reader agrees on every
  file.** `tests/documentation_samples.py` matches a fence grammar and tracks the fence
  width, and `_second_reader_block_count` uses string operations alone. **The two readers
  disagreed on the first run, and the disagreement was a real defect.** Four files of
  `docs/specs/foxio/` each hold an inline code span that opens a line with three
  backticks, and the second reader read each one as a fence. The floor was then set from
  the corrected reader, because #302 set its floor from a reader that skipped every
  wrapped row. **The census reads 43 blocks that run, 2 that raise a named error, 94 that
  the harness skips and 18 that carry output.** A `python` block and a `bash` block run
  by default. `<!-- sample: skip <reason> -->` states why a block runs never, and
  `<!-- sample: raises <error> <reason> -->` states the error a block raises on purpose.
  A skip reason shorter than four words fails a case, so no skip is silent. **14 samples
  carry a skip marker and 80 blocks of `docs/specs/` carry a directory reason**, because
  that directory holds the specification package and the verbatim FoxIO transcription.
  **No sample reaches the network**, and a fixture refuses every outbound connection
  while a Python sample runs. **Five scripts of `examples/` run under six command lines.**
  `examples/live_traffic_fingerprinting.py` gained a `--pcap` option that passes
  `offline` to `sniff`. **Four mutations prove the harness discriminates**, one for each
  of the README Python path, the README shell path, the `docs/` path and the `examples/`
  path, and each was restored. New files `tests/documentation_samples.py`,
  `tests/test_documentation_samples.py` and `tests/test_examples.py`, and a new `samples`
  job in `.github/workflows/test.yml`. **The merge with #64 exposed a hole in the first
  form of this harness.** `PYTHON_SAMPLE_FILES` read the keys of a table somebody
  maintained by hand, so a page absent from that table was read, counted and classified
  as runnable, and then never run. A probe page under `docs/reference/` holding a broken
  import proves it: the reader called the block runnable and the execution cases reported
  `3 passed`. **The file set now derives from the filesystem and the block counts stay
  measured by hand**, because the only tool that could derive a count is the reader the
  cases exist to check. `MINIMUM_BLOCKS_PER_PAGE` is a floor for each page and no longer
  an exact count. `test_the_execution_cases_reach_every_sample_the_reader_calls_runnable`
  compares the reader against the runner, so the two cannot drift apart again. The five
  pages #64 added hold `:::` directives and no fenced block, so both counts stay at 157.
  No file under `ja4plus/` changes and no fingerprint moves.

- **The `dropped` field of the statistics line reports the drop count of the capture
  socket on macOS** (#423). Round 186. #55 built the field, `MonitorStats` accepted a
  `dropped_source`, and `ja4plus/cli.py` passed none, so every monitor read `dropped=null`
  whatever the capture layer knew. `read_interface` now attaches the socket it opened to a
  `CaptureDropCount`, and `MonitorStats` calls that object for each line.
  `_L2bpfSocket.get_stats` reads the `BIOCGSTATS` ioctl at
  `scapy/arch/bpf/supersocket.py:297`, and `AsyncSniffer._run` holds the socket it opens in
  a local name at `scapy/sendrecv.py:1205`, so a caller reaches the socket through the
  `opened_socket` argument alone. **The reading came from a real capture socket of the
  development host, and #423 bars an injected one.** This project has recorded sixteen
  instances of a comparison that is never made reading as a comparison that passes, and a
  criterion marked met against a fake socket would be the seventeenth. The grant was
  measured at the moment of the run: `/dev/bpf0` through `/dev/bpf3` opened, `/dev/bpf4`
  answered `[Errno 13] Permission denied`, and `/dev/bpf5` and above answered
  `[Errno 2] No such file or directory`. **Each live case captures on the loopback
  interface and it generates every packet it reads.** A monitor on `lo0` read 4 packets of
  one TCP connection this run opened, over an `L2bpfListenSocket`, and reported
  `dropped=0`. **A count of 0 on a clean capture proves nothing**, because a field no code
  writes reads the same way. A second case therefore opens a real capture socket with a
  4096-byte kernel buffer, sends 50 UDP packets of 1400 bytes to the loopback address, and
  reads `received=55 dropped=46`. **Two mutations prove that case measures a real drop**:
  the whole 65535-byte buffer and a burst of one packet each fail it with
  `AssertionError: 0 not greater than 0`. **The `BIOCGSTATS` ioctl resets neither
  counter**, so the macOS monitor reports the count of the socket and accumulates nothing;
  two reads of one socket returned 29910 drops and then 59910 drops. That reading is the
  opposite of the Linux one, where `getsockopt(SOL_PACKET, PACKET_STATISTICS)` resets the
  counter as it reads, and #326 owns the Linux half. **`read_interface` reads the count
  once more before it closes the socket**, because the exit summary of FR-live-capture-8
  runs after the capture returned, and the kernel gives the file descriptor of a closed
  socket to the next file the process opens. New file `tests/test_watch_drop_count.py`
  holds 22 cases, and the whole file failed to collect before the change with
  `ImportError: cannot import name 'CaptureDropCount' from 'ja4plus.watch'`. **Where no
  `/dev/bpf` node opens, the two live cases skip and neither one passes**, and a probe that
  refused the device reported the skip reason
  `this host opened no capture socket on 'lo0': [Errno 13] Permission denied`. **Five more
  mutations prove the wiring**: a drop count that reports nothing fails 10 cases, a capture
  that attaches no socket fails 3, a capture that reads no count before the close fails 3,
  a command that passes no drop count fails 2, and a holder that keeps no last count fails
  4. Each mutation was restored. **The self-review found a race between the statistics
  thread and the close, and the class now holds a lock.** The statistics thread reads the
  socket while the capture closes it, and `SuperSocket.close` calls `os.close` and then
  sets `closed`, so a reader between the two statements reads a released file descriptor.
  `CaptureDropCount.release` holds the lock over the last read and over the drop of the
  socket, and `read_interface` calls it before the close. **Two of the three mutations that
  cover the guard passed against the first form of the cases**, which is the fault this
  project records sixteen times, and both cases were repaired until each mutation failed
  one. A socket that made every read wait blocked the release inside the ioctl rather than
  on the lock, so only the first read waits now. A case that read a closed socket could not
  see the difference between a release and a refresh, so it reopens the socket under
  another count and models the reused file descriptor. **The release now runs inside its
  own `try`**, because an exception there would leave the capture socket open for as long
  as the process runs. `docs/specs/features/06-live-capture.md` gains FR-live-capture-15
  and FR-live-capture-16, and the `## Terms` table gains `drop count`. The measurements ran
  on macOS 26.6.1, build 25G76, against `scapy` 2.7.0 and Python 3.14.3, on 2026-08-10.
  **No file under `ja4plus/fingerprinters/` changes and no fingerprint moves.** The
  conformance suite reports 1532 passed, 143 skipped and 134 xfailed before and after. The
  unit suite rises from 3827 passed to 3851 passed. Coverage holds at 94%, the total misses
  hold at 273 while the statement count rises from 4253 to 4292, and `ja4plus/watch.py`
  holds 99%. **Every count above measures this change against the base commit `cf77598`.**
  The branch then took the integration branch of batch #499, and the merged tree reports
  3901 passed and the same conformance counts.

- **The `dropped` field of the statistics line reports the drop count of the capture
  socket on Linux** (#326). Round 192. #423 closed the macOS half and it left the Linux
  half open, because no Linux host had run the reading. **`scapy` 2.7.0 calls `getsockopt`
  in no file**, which a `grep` over the installed package of the granted host confirms.
  The kernel reports a drop count, `scapy` reads it nowhere, and `ja4plus` now reads the
  socket option itself in `packet_statistics_drops`. That reader reaches the packet socket
  through `SuperSocket.ins`, which holds the `socket.socket` the Linux capture opened.
  **The Python `socket` module publishes neither constant**, and both names read `None`
  there, so `ja4plus/watch.py` defines them from the kernel headers of that host.
  `/usr/include/x86_64-linux-gnu/bits/socket.h:151` reads `SOL_PACKET 263` and
  `/usr/include/linux/if_packet.h:44` reads `PACKET_STATISTICS 6`. `struct tpacket_stats`
  at `/usr/include/linux/if_packet.h:77` holds `tp_packets` and then `tp_drops`, each one
  an `unsigned int` of the host byte order, so the reader unpacks eight bytes and takes
  the second field. A reader of the first field would report the received count as the
  drop count. **Warning: the kernel resets both counters as the read returns them.**
  `man 7 packet` of that host states the rule: `Receiving statistics resets the internal
  counters.` `CaptureDropCount` therefore adds each Linux reading to a running total,
  where the macOS reader reports the count of the socket and accumulates nothing.
  **The reset is a measurement here and not a premise.** One packet socket on `lo`, with a
  2304-byte receive buffer, answered `first=(100, 99)` and then answered `second=(0, 0)`,
  with no packet between the two reads. **Each live case captures on the loopback
  interface and it generates every packet it reads.** A monitor on `lo` read 4 packets of
  one TCP connection this run opened, over an `L2ListenSocket`, and reported `dropped=0`.
  **A count of 0 on a clean capture proves nothing**, because a field no code writes reads
  the same way. A second case therefore sends 50 UDP packets of 1400 bytes to the loopback
  address and reads a total of 99 drops, then sends 8 more packets and reads a total of
  115. **The second burst is far smaller than the first one**, so a monitor that reported
  the last reading would report a smaller count after it. **A mutation proves that the
  case bites**: `self._dropped = increment` in place of the sum fails 5 cases, among them
  the live one, which reports `AssertionError: 0 not greater than 0`. The mutation was
  restored. **The cases came first**, and the whole file failed to collect against the
  base implementation with `ImportError: cannot import name 'PACKET_STATISTICS' from
  'ja4plus.watch'`. **Where the host grants no `CAP_NET_RAW`, each live case skips and
  none of them passes.** `docs/specs/features/06-live-capture.md` gains
  FR-live-capture-17, one behaviour rule, two acceptance criteria and the section
  `## The Linux drop count`, and it now records no open question.
  `tests/test_watch_drop_count.py` rises from 22 cases to 38. **The live measurements ran
  on Linux 6.11.0-29-generic, against `scapy` 2.7.0 and Python 3.12.7, on 2026-08-10.**
  The host is shared, so the run read `uptime` before and after: `load average: 6.08` and
  then `load average: 5.91`, on 56 cores. The five gates ran on macOS 26.6.1, build 25G76,
  against `scapy` 2.7.0 and Python 3.14.3. **No file under `ja4plus/fingerprinters/`
  changes and no fingerprint moves.** The conformance suite reports 1532 passed, 143
  skipped and 134 xfailed before and after. The unit suite rises from 3950 passed and 4
  skipped to 3963 passed and 7 skipped, and the three new skips are the Linux cases on a
  macOS host. **Coverage holds at 94%**, the total misses hold at 273 while the statement
  count rises from 4292 to 4316, and `ja4plus/watch.py` holds 99%.

- **A case that skips on every job of the matrix fails the run** (#524). Round 197. **A
  skip is not a pass, and a case that runs nowhere is not a case.** #438 measured that
  shape: `tests/test_round_entry_existence.py` reported a skip on every job of
  `.github/workflows/test.yml` from the day it was written, and every job stayed green
  while the case refused nothing. **One job reads no such case, because one job reads one
  environment.** A macOS case that skips on Linux is correct, and a Linux case that skips
  on macOS is correct. **The union of the six reports of the `test` job is the first
  reading that tells a correct skip from a case the suite runs nowhere.**
  `.github/workflows/test.yml` gains the job `skip-gate`, which depends on the `test` job,
  downloads the six `test-results-*` artifacts and fails a case that every report records
  as skipped. `tests/skip_gate.py` holds the condition and `tests/test_skip_gate.py` holds
  that file with 28 cases. **The reading takes no new dependency**: the workflow already
  writes one JUnit report for each matrix job with `pytest --junitxml`, and a `testcase`
  element with a `skipped` child names a case that job ran no assertion for. **An expected
  failure carries a `skipped` element too, and the first run of the gate measured that
  trap**: 8 of the 19 cases it named were `xfail` entries that every job runs. The element
  carries `type="pytest.xfail"` there, `reports_a_skip` reads that attribute, and a type the
  reader does not know still counts as a skip. `tests/universal_skips.json` holds the
  allowlist, each entry names the reason that stops its case, and the gate fails an entry
  that names no reason whatever the reports hold. **A report the download omits is not a
  passed job**, so the gate also fails a download smaller than the matrix. **The gate reads
  one download directory and never the checkout**, because #473 measured a reader that
  walked the repository root and picked up a worker worktree under `.claude/`.
  **The gate is proven on the runner in both directions**, on pull request #526 into
  `batch/523-conformance-and-claims`, which merged into nothing and closed with its branch
  deleted. **The red direction ran at
  https://github.com/Crank-Git/ja4plus/actions/runs/31408763259**, where every other job
  concluded `success` and `skip-gate` concluded `failure` on
  `tests.test_universal_skip_proof::test_the_case_that_skips_in_every_environment`. **The
  green direction ran at
  https://github.com/Crank-Git/ja4plus/actions/runs/31412758369**, where the same job read
  the suite as it stands and concluded `success` with all twelve jobs green. **A pull
  request that conflicts with its base creates no run at all**, which this proof measured
  three times: the provider reports `mergeable: CONFLICTING` and it holds no run for the
  head, because the workflow runs against a merge commit that does not exist. That is a
  fourth way for a run to be absent, beside the two `.claude/rules/batch-gate.md` already
  names. **The census classifies all 40 skip sites of `tests/` in
  the four forms `skipTest(`, `pytest.skip(`, `skipIf(` and `skipUnless(`: 28 of class a,
  10 of class b and 2 of class c.** The 10 of class b are one site of
  `tests/test_batch_gate_protection_rule.py`, which reads a branch-protection call that the
  provider grants to an administrator alone, and nine sites of
  `tests/test_watch_drop_count.py`, which open a real capture socket that no runner grants.
  **The 2 of class c are `tests/test_round_entry_existence.py:521` and `:525`**, whose case
  reads a commit that the clone of depth 1 does not hold, and #528 holds that finding. **One
  further class c site sits outside the four forms**: `tests/test_documentation_site.py:222`
  carries a `pytest.mark.skipif` and its case needs the `docs` extra that no job installs.
  #529 holds it. **The gate reads the six matrix jobs and no other job**, so a conformance
  case that skips everywhere reaches it nowhere, and #530 holds that reach. **The unit
  suite rises from 4066 passed to 4108 passed**, with 7 skipped and 8 xfailed on each side,
  and the conformance suite reports 1635 passed, 143 skipped and 140 xfailed. **Coverage
  holds at 94%** with 4316 statements and 273 misses, which the base commit reports.
  `ruff check`, `ruff format --check` and `mypy --strict ja4plus/` each report no issue.
  `docs/specs/features/11-pre-release-validation.md`
  gains `FR-pre-release-validation-35` through `FR-pre-release-validation-38` and three
  acceptance criteria, and `.claude/rules/batch-gate.md` gains the section
  `## A case that skips on every job fails the run`. **`skip-gate` is a twelfth check and
  the required list of `dev` holds eleven names**, so the branch protection rule reaches
  this check once the user adds the name to it. A red `skip-gate` fails the run whatever
  that rule holds, and the batch gate reads the run conclusion. **No file under `ja4plus/`
  changes and no fingerprint moves.**

- **The skip gate reads the report of every job that runs cases** (#530). Round 201.
  **A reader that covers part of the suite reports a clean corpus over the part it cannot
  see**, and #524 bound the gate to the six reports of the `test` job. That job runs
  `pytest tests/ -m "not spec_validation"` and `tests/conftest.py` deselects the
  `installed_wheel` marker, so it collects 4150 cases of the 6111 the suite holds. **A read
  of 2026-08-10 reports 1918 cases of the `conformance` job and 43 of the `installed-wheel`
  job that no report of the `test` job holds**, which is 32 percent of the suite. The `fuzz`
  job holds 127 cases and the `samples` job holds 31, and the `test` job holds every one of
  those 158. **The `skip-gate` job now waits for all five jobs and downloads ten reports**,
  under the pattern `*-results*`. **The gate binds every job that runs cases, and not the
  jobs that add a case today**, because a list of the second kind goes stale on the day a
  job changes its selection. `tests/test_skip_gate.py` reads `.github/workflows/test.yml`
  instead: every job that runs `pytest` writes a report, the download pattern matches the
  artifact name of each one, and the `needs` list of `skip-gate` names all of them. **The
  verdict reads over the jobs that select the case and over no other job**, so a conformance
  case rests on one environment where a matrix case rests on six. The census names the
  report that holds each case it lists, and **#530 declined a job field on an allowlist
  entry on that reading**, because a derived scope needs no hand maintenance. **A case that
  no job selects reaches no report**, and the gate holds no such case; the rule file records
  that limit rather than a reader taking a green gate for a statement about it. **The
  conformance suite reports 143 skips and all 143 read `not applicable:`**, which one cross
  product produces where the vector holds no value for the method and this project produces
  none. **All 143 belong to one function that ran 199 other parameter sets**, so the
  function asserts and no case runs nowhere, and a pass in place of the skip would assert an
  equality over two empty sets, which #524 put out of scope. An entry of
  `tests/universal_skips.json` therefore names one case under `case`, or one class of skip
  under `skip_message_prefix`, and one prefix entry stands in place of 143 case entries.
  **A prefix entry covers a case only where every report that skips it states that same
  prefix**, so a second reason on one job takes the case back out of the class. The census
  reports the count each prefix entry covers and names none of those cases one by one,
  because 143 near-identical lines would bury every case-level line. **The gate is proven on
  the runner in both directions, on the branch `issue/530-skip-gate-beyond-the-matrix`.**
  The red direction ran at
  https://github.com/Crank-Git/ja4plus/actions/runs/31419291939 with the widened reader and
  no prefix entry. Every other job of that run concluded `success` and `skip-gate` concluded
  `failure`. Its census reads `The skip gate read 10 reports that hold 6129 cases between
  them, and found 155 cases that ran on no job.`, and 143 of the 155 are parameter sets of
  `tests.test_spec_validation::test_the_produced_occurrence_keys_equal_the_reference` that
  the six-report reader accepted. **A manual run carries no base commit**, so
  `tests.test_round_entry_existence::test_the_change_set_of_this_branch_records_a_round`
  skipped on all six matrix jobs of that run and stands among the 155. That case runs on a
  pull-request run, so the green direction ran at
  https://github.com/Crank-Git/ja4plus/actions/runs/31420269200, which the pull-request
  event of #540 started with the prefix entry in place. All twelve jobs of that run
  concluded `success`, and its census reads `The skip gate read 10 reports that hold 6132
  cases between them, and found 153 cases that ran on no job.` beside the line
  `- 143 cases: allowed by the skip message prefix 'not applicable:'`. **The sub-merge gate
  of batch #535 then found a case that passes on each branch and fails on the merge
  result**, which is the shape that gate exists to catch. #529 added
  `test_the_skip_allowlist_holds_no_entry_for_the_slug_case`, which read every entry as
  `entry["case"]`, and the prefix entry of this round holds no `case` key, so that reader
  raised `KeyError` on the merged tree. **The reader is what accepts both intents**, so
  `tests/test_documentation_site.py:349` reads `entry.get("case")` and the assertion of #529
  stays exactly as strong: None equals no case identifier.
  `test_the_slug_reader_accepts_an_entry_that_names_a_class_of_skip` holds the repair and
  `test_the_slug_reader_still_finds_the_slug_case_in_an_entry` states the floor, so a reader
  that found nothing fails rather than passes. **The merge result runs green on the runner
  at https://github.com/Crank-Git/ja4plus/actions/runs/31423103064**, where all twelve jobs
  concluded `success` and the census reads `The skip gate read 10 reports that hold 6137
  cases between them, and found 152 cases that ran on no job.`
  `docs/specs/features/11-pre-release-validation.md` gains
  `FR-pre-release-validation-35a`, `FR-pre-release-validation-36a`,
  `FR-pre-release-validation-38b` and `FR-pre-release-validation-38c`, plus three acceptance
  criteria. **#529 landed first and keeps `FR-pre-release-validation-38a`**, which both
  rounds had allocated. `.claude/rules/batch-gate.md` gains two subsections. **No file under
  `ja4plus/` changes and no fingerprint moves.**

### Fixed

- **The release body names every link absolutely, against the tag of the version** (#566).
  Round
  208. `FR-release-14a` and `FR-release-14b` state the two requirements. **The published
  body of version 1.0.0 held one relative target at line 9**, and the same body ends with an
  absolute link, so `changelog_link` already wrote the form this round adopts. The target
  reads `docs/migration-0.6-to-1.0.md`. **The relative link is
  correct in `CHANGELOG.md` and wrong in the stored release body**, because a reader of the
  repository follows it and a reader of the stored body has no base to follow it against.
  The repair therefore lands in `tests/release_body.py` alone, and this file keeps every
  relative link it holds. New reader `absolute_links` writes the copy the release carries,
  and `test_the_record_keeps_the_relative_link_that_the_release_body_rewrites` holds that
  separation. **The reader holds three forms.** A path of the repository takes the
  repository, `blob`, the tag and the path. An anchor of the same body stays an anchor,
  because the body holds the heading it names and the version 1.0.0 body links
  `#the-fingerprints-that-move`. A target that already names an address reaches the reader
  unchanged, which `changelog_link` needs. A target that opens with one slash reads from the
  repository root, so the reader joins the tag and never a second slash. **The reader writes
  into no code block**, because a rewrite there changes an example a reader copies, and
  `breaking_heading_end` reads the same fence for the same reason. **The reader passes over
  an image**, because every URL it writes names `blob` and an image needs the raw host; the
  named part holds no image today. **The case came first and it failed on the defect**:
  `AssertionError: the release body holds the relative targets ['docs/migration-0.6-to-1.0.md']`.
  **The value of a case here is the direction it fails in**, so eight mutations of the
  reader prove both directions, each written to disk, measured and restored, and the file
  compared equal by digest `81b9767601db08411c67949f9dad01f5e9257850b137891a78c1e65368a60469`. A reader that
  loses the wiring fails `test_the_release_body_of_this_repository_holds_no_relative_link`,
  a reader that loses the anchor rule fails
  `test_the_reader_keeps_an_anchor_of_the_same_body`, a reader that loses the scheme rule
  fails `test_the_reader_keeps_a_link_that_is_already_absolute`, a reader that loses the
  code-fence rule fails `test_the_reader_rewrites_no_link_inside_a_code_block`, a reader
  that loses the repository-root rule fails
  `test_the_reader_writes_an_absolute_url_for_a_link_from_the_repository_root`, a reader
  that reads a flat link text fails `test_the_reader_reads_a_link_whose_text_holds_brackets`,
  a reader that reads a flat target fails
  `test_the_reader_reads_a_target_that_holds_parentheses`, and a fault reader that reports
  nothing fails
  `test_the_relative_link_reader_names_the_target_of_a_text_that_holds_one`. **The
  self-review found the two nested forms, and a run found neither.** A flat reader matched
  `[a [b] c](x)` not at all, so that link stayed relative and no case reported it. A flat
  reader took the target `docs/note(1` out of `docs/note(1).md` and left `.md)` outside the
  link, so **it wrote a URL that reads as complete and is not**. `LINK` now reads one
  bracket level in the text and one parenthesis level in the target. **An aggregate
  over an empty set passes**, so the body case requires two links before it reads a clean
  report, and that floor is the sixth mutation. **The provider documentation settles the
  rule for a file of a repository, and it names no release page**, so a read of the
  published page took the measurement on 2026-08-10. **The rendered release page resolves
  the relative target against the tag and answers `200`, and #566 states that it resolves
  none**, so this round corrects that sentence rather than repeats it. The stored body the
  REST API returns holds the relative target alone, and `gh release view`, an RSS feed and a
  mirror each read that same text, so the repair stands for every reader outside the
  rendered page. The body of version 1.0.0 grows from 4706 to 4755 characters against a
  limit of 125000. `docs/specs/features/09-release.md` gains `FR-release-14a`, one section
  and one subsection that records the measurement. No file under `ja4plus/` changes and no
  fingerprint moves.
- **The interface table of the API reference names every published name** (#562). Round
  209. `docs/api_reference.md:5` frames the page as the interface this project promises, and
  version 1.0.0 published that interface. **A review of round 206 named three names of
  `ja4plus/watch.py` outside the table**: `packet_statistics_drops`, `PACKET_STATISTICS` and
  `SOL_PACKET`. **The repair is the case rather than the three rows**, because #70 measured
  what a repair of the known sites buys: round 191 repaired one site and round 197 wrote the
  same defect into a new file. New file `tests/test_api_reference_interface_table.py` holds
  23 cases. **It reads the `__all__` of every published module against the table rows of the
  page, and the reader found 13 names rather than 3.** A published module is a tracked module
  under `ja4plus/` that states `__all__`, which is 6 modules and 69 names; the file list comes
  from `git ls-files`, because #473 measured that a walk of the checkout reads the pages of
  every live worker worktree. **The reader takes no module set from the headings of the
  page.** The page holds a `### ja4plus.<module>` heading for five of the six, so a reader
  keyed on those headings would read none of the seven names of `ja4plus.output`, and #530,
  #524, #438 and #70 each recorded that shape. **The page holds two table shapes and the
  reader reads both**: `| Class/Function | Description |` states the name first, and
  `| Group | Names |` states the 25 top-level names second. It therefore reads the name cells
  of a body row and it reads no code span outside a table, so the paragraph that names
  `packet_statistics_drops` documents nothing. **The cases came first**, and
  `test_the_interface_table_names_every_published_name` failed with the 13 names: the 7 of
  `ja4plus.output`, and `DEFAULT_CONNECTION_TIMEOUT`, `DEFAULT_MAX_CONNECTIONS`,
  `PACKET_STATISTICS`, `SOL_PACKET`, `STATISTICS_THREAD_NAME` and `packet_statistics_drops`
  of `ja4plus.watch`. **A restored mutation proves that the corpus case bites**:
  `test_the_corpus_case_fails_a_table_that_drops_one_row` removes the row that names
  `SOL_PACKET`, reads `['ja4plus.watch.SOL_PACKET']` back, then reads the whole text again
  and reads no missing name. That mutation runs over the text in memory and it writes no
  file, so `docs/api_reference.md` holds the row throughout. **Four cases state the floor**,
  because a reader that finds nothing reports a clean table it never read: the module set
  holds at least 6 modules and names `ja4plus`, `ja4plus.watch` and `ja4plus.output`, the
  published names reach 60, the table names reach 100, and `ja4plus.__all__` holds the 25
  names the page promises. Six rows join the `### ja4plus.watch` table and the new
  `### ja4plus.output` section states the three writers, the two module constants and the
  `build_writer` call. **A self-review found that the first reader read the whole row, and
  it reported one name the page states in no cell of its own.** `ProcessorStats` reached the reader through
  the description of the `.stats()` row at `docs/api_reference.md:310` and through the table
  header `| Field of `ProcessorStats` | Description |`, and the page gave the class no row.
  **The reader now reads a name cell alone**, which holds code spans, commas and spaces and
  no other text, and it drops every header row. That rule reports one miss over the 69
  published names and it costs no other name, so `ProcessorStats` joins the
  `### ja4plus.processor` table. **A second self-review read the new prose against the
  `## Terms` table and found one barred word.** The `packet_statistics_drops` row read
  `Return the drops one Linux packet socket counted since the last read, or None`, and row 86
  of that table bars `drops` in favour of `drop count`. The identifier keeps its name and the
  description now names the term. **Round 205 built a case that bars one noun, and no case
  bars the other 258 rejected words**, so a sweep of this class stays a reading for a later
  round.
  **`docs/migration-0.6-to-1.0.md:3` read
  `Version 1.0.0 follows version 0.6.0, and no version stands between them.`, which restates
  the page title.** It now tells a reader how to read the version the environment holds, and
  it names no release that a later version makes false; #545 removed the sentence that named
  what the package index carried, and this round restores no such claim. `mkdocs build --strict` passes.
  **No file under `ja4plus/` changes and no fingerprint moves.**

- **The documentation states no version claim and no conformance claim that version 1.0.0
  makes false** (#545). Round 206. **`docs/migration-0.6-to-1.0.md:3` read
  `Version 0.6.0 is the released version on PyPI. Version 1.0.0 is not released yet.`, and
  the preamble of this section held the same two sentences.** Both become false at the
  release. The sweep read the four classes #545 names over `README.md`, every tracked page
  under `docs/` outside `docs/specs/`, and this file. **Class 1 reports 4 instances**: the
  two sentences above, the `Unreleased` release of the schema history in
  `docs/output-schema.md`, and a sentence of `docs/api_reference.md` that named version
  1.0.0 as the first release that may make the lookup interval configurable. **Class 2
  reports 3 instances**, all of them stale at round 196: the heading
  `### The Rust snapshot is the only FoxIO reference this project holds for JA4T`, the
  heading `### No FoxIO vector validates JA4T or JA4TS`, and the paragraph of
  `docs/implementation_notes.md` that named the Zeek baselines as the one JA4TS reference.
  `tests/foxio_vectors/wireshark_expected/` holds 118 `ja4.ja4t` values and 58 `ja4.ja4ts`
  values across 26 files, which a read of the committed files measures. **Class 3 reports 2
  instances**: `docs/usage.md` stated that the `dropped` field reads `null` today, and
  `docs/api_reference.md` stated that the field reads `null` on Linux. Round 192 gave the
  field a real reading on Linux through `packet_statistics_drops`. **The statistics line of
  `README.md:149` holds `dropped=0`, which round 192 makes correct**, so it needs no
  repair. **Class 4 reports 0 instances**, and no page calls this project alpha or
  unstable. New file `tests/test_documentation_version_claims.py` holds 13 cases. It reads
  the declaration of `ja4plus/__init__.py` and every version this file records a section
  for, and it refuses a sentence that calls one of them unreleased. **The declared version
  reaches the set through `ja4plus.__version__` and never through a literal**, so #543
  moves the set rather than breaks it. The reader keeps the preamble of this file, cuts
  every entry, and cuts the release heading that #543 dates. **Its fence reader refuses a
  line that opens and closes a code span with three backticks**, which is the shape
  `docs/specs/foxio/JA4X.md:235` holds and the shape that cost #533 nine missed instances.
  Three cases failed before the repairs. **A restored mutation proves the rule bites**: the
  sentence `Version 0.6.0 is not released yet.` in `docs/migration-0.6-to-1.0.md` fails
  `test_no_page_calls_a_checked_version_unreleased` against the current declaration. **The
  corpus floor is 20 pages and the corpus holds 28**, and five anchor files stand beside
  it. **A claim no case holds is a finding rather than a repair**, and the pull-request body
  carries the two this sweep found. `mkdocs build --strict` passes. **No file under
  `ja4plus/` changes and no fingerprint moves.**
- **The release skill reads the version from `ja4plus/__init__.py`** (#512). Round 202.
  **Step 1 of `.claude/skills/release/SKILL.md` named `pyproject.toml` as the one version
  declaration, and it said that `ja4plus/__init__.py` reads the value with
  `importlib.metadata`.** #67 reversed both directions two rounds earlier: the declaration
  is the plain string assignment at `ja4plus/__init__.py:101`, and `pyproject.toml` names
  `version` in its `dynamic` list and reads it from `ja4plus.__version__`. **A maintainer
  who followed step 1 edited a file that declares no version**, so the release shipped the
  old number. Step 2 held the same defect in a second form: it read the version out of
  `pyproject.toml` with `tomllib`, which the `[project]` table no longer holds, and
  `tomllib` reaches no Python 3.9 job of the matrix. Step 1 now names the file and the
  line, states that a bump edits that line alone, and carries two rules a bump needs.
  **`setuptools` reads the value from the syntax tree of the module**, so the assignment
  stays a plain string, because #67 measured that a computed value makes a build import
  the package and every dependency it loads and that failure appears at release time. **A
  bump needs a matching `## [<version>]` section of `CHANGELOG.md`**, which
  `tests/release_body.py` reads for the release body, so an absent section fails step 5.
  Step 2 now reads `package_version`, `version_disagreement` and `changelog_disagreement`
  of `tests/version_gate.py`, which is the reader `tests/test_version_gate.py` holds cases
  against, so the manual check and continuous integration read one condition. **A skill
  file carried no case until this round, and that is why the defect survived two rounds.**
  `tests/test_release_skill.py` holds 15 cases, and every one of them reads the repository
  rather than a second copy of the skill text. The source cases open the file the skill
  names, read the line the skill names, and require `PACKAGE_DECLARATION` of
  `tests/version_gate.py` to match it, and one case requires `declaration_files` to report
  that same file and no other. The command case extracts the fenced block of step 2, undoes
  the indent of the numbered step, runs it in a subprocess at the repository root, and
  requires the version that `ja4plus/__init__.py` declares in the output. **A line number
  goes stale in silence, and this reader fails loudly instead**, so the case set holds a
  mutation that names line 102 and it reports what that line holds. Eight of the 15 cases
  failed against the unrepaired file, on
  `AssertionError: assert 'the release skill names no version source and no line' is None`
  among others. A restored mutation that returns step 1 to `pyproject.toml` fails three
  cases, and the first of them reports the line below.

  ```text
  assert 'line 20 of `pyproject.toml` reads \'dynamic = ["version"]\' and declares no `__version__`' is None
  ```

  **Every pattern of the new file joins its words with `\s+`**, because the skill wraps at
  90 columns and a literal space matches no sentence that wraps between two of its words.
  **Steps 3, 4, 5 and 6 rest on no part of the old arrangement**, and this round leaves all
  four unchanged: `tests/release_verification.py`, the `installed_wheel` marker,
  `tests/release_body.py` and `gh run list` each read the package version already. **The
  table of `### The version count, measured on 2026-08-09 and settled on 2026-08-10` in
  `docs/specs/features/09-release.md` records a past read and this round rewrites none of
  it.** No file under `ja4plus/` changes and no fingerprint moves.
- **The batch-gate rule records the twelfth required context of `dev`** (#546). Round
  203. **The user added `skip-gate` to the branch protection rule of `dev` on 2026-08-10**,
  and `.claude/rules/batch-gate.md` stated eleven required contexts. Two cases of
  `tests/test_batch_gate_protection_rule.py` failed on `dev` at `61e04f1`:
  `test_the_provider_requires_the_contexts_the_rule_file_lists` and
  `test_the_provider_carries_the_stated_application_on_every_context`. **The repair is the
  record, and no assertion of those cases moved.** The read of 2026-08-10 that #546 took
  returns `200` with twelve required contexts: `lint`, `fuzz`, `samples`, `conformance`,
  `installed-wheel`, the six `test (...)` entries of the matrix, and `skip-gate`. Every
  entry of `required_status_checks.checks[]` carries `app_id` 15368, `enforce_admins` reads
  `false`, `strict` reads `false`, and `gh api repos/Crank-Git/ja4plus/rulesets` returns
  `[]`. **The protection section holds two reads of one date**, so each record names the
  issue that took it: #480 read eleven contexts and #546 read twelve. The eleven-context
  reading stays as a quoted record under a paragraph that marks it superseded, and the
  2026-08-09 reading already holds that form. **A reader who meets a new required context
  needs the condition that turns it red**, so the section states that `skip-gate` fails a
  case which every report records as skipped, and it names Round 201 as the round that
  built the job. New case
  `test_the_rule_file_states_what_the_twelfth_required_context_refuses` holds that
  statement, and it failed before the repair. **A self-review read the first form of that
  case as satisfiable by prose that names the check and states no condition.** The case now
  cuts every fenced block before it reads a sentence, because the check-name list holds no
  full stop and joins the sentence beside it. It also requires the word `skipped`, which
  names the input that turns the check red. **Two mutations prove that it bites**: prose
  that drops `skipped` and prose that names no check each fail it.
  `.github/workflows/test.yml` and
  `docs/specs/features/09-release.md` each stated the eleven in live prose, and both now
  state the twelve. **The dated records keep the eleven**: the entry of Round 197 in this
  file, the row of Round 174 in `docs/specs/spec.md` and the quoted reading of the rule
  file each record a past measurement, and this round supersedes such a record rather than
  rewrites it. **No file under `ja4plus/` changes and no fingerprint moves.**
- **A manual run of `Tests` names its own reference commit** (#541). Round
  204. **A manual run carried no pull request, so the step `Fetch the base commit of the
  pull request` ran nowhere and the `skip-gate` job failed every manual run.** Run
  https://github.com/Crank-Git/ja4plus/actions/runs/31421263768 holds the measurement. It
  reads `event=workflow_dispatch` and `conclusion=failure`, its `skip-gate` job reads
  `failure`, and every other job of that run reads `success`.
  `tests.test_round_entry_existence::test_the_change_set_of_this_branch_records_a_round`
  skipped on all six jobs of the matrix, because `ROUND_ENTRY_REFERENCE` stayed empty and
  the clone of depth 1 holds no `origin/dev` ref for `git merge-base` to read. **A push
  event is unaffected, and that is measured rather than assumed**: `actions/checkout`
  writes `origin/dev` on a push to `dev`, and the push run of `dev` at `31cca24` holds the
  `skip-gate` job and concluded `success`. **`.claude/rules/batch-gate.md` names the manual
  run as the recovery path where a push event and a pull-request event created none**, so
  the defect produced a red run on every branch and left a reader unable to tell a real
  failure from that one. **The gate is right about what it measures and wrong about what it
  concludes**: a case that a given event does not select is no finding of that event. **This
  round takes the reading that makes the case run on every event, and it declines the two
  readings that excuse the skip on one.** The first declined reading runs `skip-gate`
  nowhere on a manual event, which leaves the recovery path with no skip gate at all. The
  second declined reading accepts the skip where the run carries no pull request, which
  leaves the case unrun on the one path a reader reaches for where every other path failed.
  **The `test` job gains the step `Resolve the reference commit of a run that carries no
  pull request`**, under `if: github.event_name != 'pull_request'`. It reads
  `gh api "repos/$GITHUB_REPOSITORY/compare/dev...$GITHUB_SHA" --jq .merge_base_commit.sha`,
  fetches that one commit at depth 1 into `refs/ja4plus/round-entry-base`, and writes it
  into `ROUND_ENTRY_REFERENCE`. **The provider reads the merge base, because the clone of
  depth 1 holds no history for `git merge-base` to read.** The basehead form is
  `BASE...HEAD` and the response holds `merge_base_commit`. Verified against
  https://docs.github.com/en/rest/commits/commits?apiVersion=2022-11-28 (retrieved
  2026-08-10). The read names `dev`, which is the first ref of `REFERENCE_BRANCHES`, so the
  runner and a local checkout read the change set against the same commit. **The step
  declines `continue-on-error` for the reason #438 states**: a failed read leaves the
  variable empty, the case skips, and the `skip-gate` job then fails the run on a case that
  ran nowhere. **The self-review found that a push to `master` carries the same defect, and
  the condition names the pull request for that reason.** `actions/checkout` writes the one
  remote-tracking ref the event names, so a push to `dev` holds `origin/dev` and
  `git merge-base` answers, and a push to `master` holds `origin/master` alone and it
  answers nothing. **A promotion of `dev` to `master` is a push of that second kind**, so a
  condition of `github.event_name == 'workflow_dispatch'` would leave the release run red.
  No push run of `master` has measured that state since round 197 added the `skip-gate`
  job, and the widened condition removes the question rather than records it. **The two
  `if` conditions of the `test` job now cover every event this workflow accepts.** **The
  cases came first**, and
  `test_the_test_job_resolves_the_reference_commit_of_a_manual_run` and
  `test_the_batch_gate_rule_states_the_reference_commit_of_a_manual_run` each failed against
  the workflow and the rule of the base commit. **The repair is proven on the runner in both
  directions, because a green manual run alone would also follow from a gate somebody turned
  off.** The green direction ran at
  https://github.com/Crank-Git/ja4plus/actions/runs/31429213997, a manual run of the branch
  head `8ba045b`. All twelve jobs concluded `success`, the step `Resolve the reference
  commit of a run that carries no pull request` wrote
  `61e04f121624dda8a415a8a71e3148681f2bfb22` into
  `refs/ja4plus/round-entry-base`, and the log of `test (ubuntu-latest, 3.13)` records
  `tests/test_round_entry_existence.py::test_the_change_set_of_this_branch_records_a_round PASSED`.
  Its census reads `The skip gate read 10 reports that hold 6139 cases between them, and
  found 152 cases that ran on no job.` and it names that case nowhere. **The red direction
  ran at https://github.com/Crank-Git/ja4plus/actions/runs/31427370413**, the pull-request
  run of #549 into `batch/544-release-blockers`, whose head `b5b93c5` carried no skip
  keyword. That branch carried the deliberately universal skip
  `tests.test_universal_skip_proof::test_the_case_that_skips_in_every_environment` that
  round 197 used. Every other job of that run concluded `success` and `skip-gate` concluded
  `failure` on `tests.test_universal_skip_proof::test_the_case_that_skips_in_every_environment skipped on every job that selects it, so the suite ran it nowhere. The download holds 6 reports of it. Repair the case, or record the environment limit in universal_skips.json`.
  **The change-set case stands among neither census**, so the repair turned the gate off
  nowhere. #549 landed in no branch, and it is closed with its branch deleted. **Coverage
  holds at 94%**, with 4316 statements and 273 misses.
  `FR-pre-release-validation-41` states the requirement, one acceptance
  criterion reads it, and `.claude/rules/batch-gate.md` gains the subsection
  `### A manual run names its own reference commit`. No file under `ja4plus/` changes and no
  fingerprint moves.

- **The documentation slug case runs on one job of the matrix** (#529). Round 200. **The
  census of #524 read `tests/test_documentation_site.py:222` as a class c site**: the case
  skipped on all six jobs of `.github/workflows/test.yml`, and no limit of the runner
  explained it. Run https://github.com/Crank-Git/ja4plus/actions/runs/31408763259 holds the
  measurement, and the report named the reason: the `docs` extra installs pymdownx, and
  `dev` does not. **The case holds `_slug` against `pymdownx.slugs.slugify` on every published heading**, and
  a slug that moves breaks every link into that anchor. The `test` job gains the step
  `Install the documentation extra on one job of the matrix`, which runs
  `pip install -e ".[docs]"` under
  `if: matrix.os == 'ubuntu-latest' && matrix.python-version == '3.13'`. **The extra reaches
  one job and not six.** `griffe` 2.1.0 requires Python 3.10 and the matrix runs Python 3.9,
  so the Python 3.9 job can never install this extra, and an install on all six jobs is no
  reading at all. The skip gate reads the union of the six reports, so one run of the case
  is the whole requirement. A read of 2026-08-10 measured the step at 28 packages and
  125476 KB, against 197200 KB for the `dev` extra alone, so five more installs would buy
  627380 KB and nothing else. **The two extras resolve together**, which the same read
  measured: `pip install -e ".[dev]"` and then `pip install -e ".[docs]"` reported no
  conflict, and the unit suite passed in that environment. **The step names one job rather
  than a matrix variable, because a matrix variable reaches the job name.** The branch
  protection rule of `dev` holds each of eleven required check names, and a renamed job would
  meet no required check. **The third reading runs the case in
  `.github/workflows/docs-build.yml`, and this round declines it.** That workflow filters
  four paths, so a batch that touches no documentation path creates no run of it, and the
  case would then run sometimes rather than always. The skip gate downloads the
  `test-results-*` artifacts of its own run, so a case that runs in another workflow leaves
  the gate naming it. `tests/universal_skips.json` loses its entry for the case, and two new
  cases of `tests/test_documentation_site.py` hold the repair:
  `test_one_job_of_the_test_matrix_installs_the_documentation_extra` reads the step and its
  condition, and `test_the_skip_allowlist_holds_no_entry_for_the_slug_case` reads the
  allowlist. `FR-pre-release-validation-38a` states the requirement. **The repair is proven
  on the runner at https://github.com/Crank-Git/ja4plus/actions/runs/31418704343**, a manual
  run of the branch head. The report of `test (ubuntu-latest, 3.13)` records the case as run
  in 0.048 s, and the five other reports carry the skip. **The census of `skip-gate` reads 11
  cases that ran on no job of the matrix, and this case is none of them.** **A manual run
  carries no pull request**, so the step `Fetch the base commit of the pull request` runs
  nowhere and
  `tests.test_round_entry_existence::test_the_change_set_of_this_branch_records_a_round`
  skips on all six jobs. That case reads a pull-request event, so the batch pull request runs
  it. No file under `ja4plus/` changes and no fingerprint moves.

- **Every argument parser of the repository states a description that `python -OO` does not
  remove** (#513). Round 198. **`python -OO` sets `__doc__` to None on every module**, so a
  parser that reads `__doc__.splitlines()[0]` for its description raises
  `AttributeError: 'NoneType' object has no attribute 'splitlines'` before it reads one
  argument. **#70 repaired that line at `tests/release_body.py:139` at round 191, and the
  same line reached `tests/skip_gate.py:333` at round 197.** A repair of the known sites
  stops no new one, so the deliverable of this round is the case and not the repair. New
  file `tests/test_parser_description.py` parses every tracked Python file and fails a
  parser whose description reads `__doc__`. A read of `dev` at `31cca24` named four sites,
  and the case reported all four:
  `['tests/memory_ceiling_run.py:109', 'tests/mutation_cover.py:211', 'tests/mutation_sweep.py:520', 'tests/skip_gate.py:333']`.
  The first three raise and the fourth passes `__doc__` itself, which argparse accepts as
  None, so it reports no description at all. Each of the four now names a `DESCRIPTION`
  constant, which is the repair `tests/release_body.py` already carries. A second case runs
  every tool module of `tests/` twice, once plain and once under `-OO`, and it requires the
  same `--help` from both runs. **That comparison covers both failure modes at once**,
  because the first raises and the second drops the description.
  `test_the_help_comparison_fails_a_module_that_reads_the_module_docstring` writes a module
  that reads `__doc__` and measures the two outputs apart, so the comparison bites. **The
  reader takes its file list from `git ls-files` and it walks the checkout nowhere.** #473
  measured a reader that walked the repository root and picked up a worker worktree under
  `.claude/`, so its corpus grew with the number of live workers.
  `test_the_tracked_corpus_holds_an_argument_parser` and
  `test_the_tracked_corpus_holds_a_tool_module` state the floor, so a pathspec that lists
  nothing fails rather than reports a clean corpus. `FR-pre-release-validation-39`,
  `FR-pre-release-validation-39a` and `FR-pre-release-validation-39b` state the three
  requirements. **The self-review found two latent gaps in the reader itself, and
  `FR-pre-release-validation-39c` states the repair.** `ArgumentParser` takes `description`
  third, so `ArgumentParser(prog, usage, __doc__)` reached no report while the reader read
  the keyword alone. The tool reader matched the text `__name__ == "__main__"`, so a guard
  of another quote style or another operand order reached no run case. Both gaps were
  latent, because every call site of the repository writes the form each reader expected.
  **A latent gap in this reader is the defect this round exists to remove**, so both reach
  a repair and a case. The reader reports `description=__doc__ or "Read the run."`, which
  raises nothing, and that stricter reading is a decision rather than a defect: a module
  states one description, and a fallback beside `__doc__` states it twice. `pyright`
  reports no `reportOptionalMemberAccess` against the four files. No file under `ja4plus/`
  changes and no fingerprint moves.

- **The change-set defect case runs on the runner** (#528). Round
  199. **A skip is not a pass, and this case had never run on any job.**
  `tests/test_round_entry_existence.py::test_the_reading_fails_the_change_set_of_the_defect`
  reads commit `46aa502` against its parent, which is the change set #412 shipped: eleven
  sweeps, two repairs, a new test file, no `CHANGELOG.md` entry and a green gate. It is the
  one case that proves the reading finds a real change set which records no round. **The
  `actions/checkout` step makes a clone of depth 1, and that clone holds neither the commit
  nor its parent**, so the case reported `this clone holds no parent of commit 46aa502` on
  all six jobs. The census of #524 measured it in run
  https://github.com/Crank-Git/ja4plus/actions/runs/31408763259 and classed it c, which
  names a site that no limit of the runner explains. **The `test` job now fetches the two
  recorded commits, each at depth 2**, into `refs/ja4plus/recorded-defect` and
  `refs/ja4plus/recorded-control`. A fetch of depth 2 carries the commit and its parent,
  which is the pair a diff needs. **A green reading of one commit proves nothing on its
  own**, so the case set holds two directions and the runner reads both. `CONTROL_COMMIT`
  is commit `f140a5c`, which #429 shipped to add this very file, and it recorded one round,
  so `test_the_reading_passes_the_change_set_that_records_a_round` reads it and expects no
  failure. **The measured cost decided the reading**, taken on 2026-08-10 after
  `git gc --prune=now` on each read: the clone of depth 1 holds 14884 KB, the defect fetch
  raises it to 14912 KB and the control fetch raises it to 14916 KB, so the two commands
  cost 32 KB together against the 3884 KB of `fetch-depth: 0`. **The fetch names the whole
  identifier, because git resolves no abbreviation at the remote**, and
  `+46aa502:refs/ja4plus/abbrev` answered `fatal: couldn't find remote ref 46aa502` on a
  clone of depth 1. **The step carries no `if` condition**, because the two commits stand
  in the recorded history whatever event starts the run. **#528 declined
  `continue-on-error` for the reason #438 states**: a failed fetch leaves the two cases
  skipped, and the `skip-gate` job then fails the run. **The cases came first**, and
  `test_the_test_job_fetches_the_two_recorded_change_sets` failed against the workflow of
  the base commit on
  `AssertionError: assert 'DEFECT_SHA: 46aa502ca47f3c29f3c5ece15e4e78500e2f59c5' in ...`.
  **The runner read the check in both directions, on one pull request that landed in no
  branch.** The user approved that deliberately red pull request under the standing rules,
  and #538 targeted `batch/535-skip-gate-repairs`, it targeted neither `dev` nor `master`,
  and each of its two heads carried no skip keyword. **The red head `4da756b` raised in
  place of each assertion, so the run states the reading the runner made.** It ran at
  https://github.com/Crank-Git/ja4plus/actions/runs/31416675503, where every one of the six
  matrix jobs reported both cases as `FAILED` rather than `SKIPPED`, on
  `AssertionError: the runner read the defect commit: the change set holds these paths outside the two records: .claude/rules/conformance.md, docs/mutation_reports/412-utils.json, docs/mutation_settlements/412-utils.json and 3 more. CHANGELOG.md holds 64 round entries against 64 at the reference commit`
  and on `AssertionError: the runner read the control commit: None`. **The two readings on
  the runner match the two readings of the local gate word for word.** The green head
  `837f88e` carried the cases as this branch ships them, and it ran at
  https://github.com/Crank-Git/ja4plus/actions/runs/31417379359, where all twelve jobs
  concluded `success`, both cases reported `PASSED`, and the `skip-gate` job read 6 reports
  and found 10 cases that ran on no job of the matrix, all 10 allowed and neither of these
  two among them. #538 is closed and its branch is deleted.
  `tests/universal_skips.json` loses the
  entry that named this case, so the allowlist holds one open finding and #529 names it.
  `docs/specs/features/11-pre-release-validation.md` gains
  `FR-pre-release-validation-40` and one acceptance criterion, and
  `.claude/rules/batch-gate.md` records the removal beside the entry rule. **No file under
  `ja4plus/` changes and no fingerprint moves.**

- **The branch-protection claims of the batch-gate rule reach a case** (#511). Round
  194. `.claude/rules/batch-gate.md` states that each of the eleven required contexts
  carries `app_id` 15368, and `CHANGELOG.md` and the round 174 row of `docs/specs/spec.md`
  state it too. **No case read the number.** `provider_contexts` reads
  `required_status_checks.contexts`, which holds the context names alone, and the provider
  holds the application under `required_status_checks.checks[]`. The new reader
  `check_applications` reads that list, and
  `test_the_provider_carries_the_stated_application_on_every_context` requires `app_id`
  15368 on each of the eleven contexts. **The case reads its floor before it reads the
  provider**, so a file that states another number fails the case rather than compares two
  empty sets. A read of the provider on 2026-08-10 reports `app_id` 15368 on all eleven
  entries of `checks`. Where `gh` returns no reading, the case skips and it does not pass,
  and `test_the_application_case_skips_where_the_provider_returns_no_reading` measures that
  state. The same round repairs three statements of the rule file. The opening claim of
  `## The provider refuses an ungated merge` names the `enforce_admins` reading, which is
  `false`, so an administrator merge reaches `dev` with no run. The steps intro promised a
  change of the rule and the four steps below it are four reads, so it states what the
  steps do, and a case holds the verb of every step. One sentence dated its warning against the day a
  reader reads it, and it names the read of 2026-08-10 instead.
  `test_the_opening_claim_of_the_protection_section_names_its_condition`,
  `test_the_steps_of_the_protection_section_read_the_rule_and_change_nothing` and
  `test_no_live_sentence_of_the_rule_file_dates_itself_against_the_reader` hold the three
  repairs, and each reader runs in both directions.
  `tests/test_batch_gate_protection_rule.py` gains 26 cases and it holds 119. **No file
  under `ja4plus/` changes and no fingerprint moves.** The unit suite reports 4065 passed,
  7 skipped and 8 xfailed, and coverage holds at 94% with 4316 statements and 273 misses.

- **The sentence-length rule exempts the two records and no other document** (#457).
  Round 180. #393 found about twelve sentences of its own Changelog row past the 25-word
  limit, and that finding is correct against the letter of the rule. All 159 numbered rows
  read the same way, so a row written to the limit is a house-style change for the whole
  record. **The user ruled on 2026-08-10 that the record is exempt.** A dated record of a
  past measurement is quoted and not rewritten. A rewrite of the rows falsifies nothing they
  record, and it does mean that the text a past reader saw is not the text a future reader
  sees. `.claude/rules/ste.md` gains the section `## The one exemption`, which names the
  entries of `CHANGELOG.md` and the `## Changelog` table of `docs/specs/spec.md`. **The
  exemption names a path and never a class of files.** A blanket exemption for any file
  whose name holds the word `changelog` reaches `docs/CHANGELOG.md`, which this ruling never
  read. New file `tests/test_changelog_sentence_exemption.py` holds 27 cases.
  `exempt_records` reads the list of that section alone, `reaches` matches one document
  against one record, and `evaluate` reports three states: a record the ruling names
  nowhere, a document the exemption reaches outside the two records, and a document set
  below the floor of 40. The document set reads `git ls-files -z '*.md'`, which names 59
  pages, and an anchor case holds one page of each depth and of each root. **An aggregate
  over an empty set passes**, so a reading over no document fails there rather than
  reporting a green result. **The reader reads a path before a blanket word.** The first
  item holds the word `each` in the clause `which each record one round`, and the first form
  of the reader read that item as a class of files. **The sentence reader drops the emphasis
  marks first.** This project opens a paragraph with a bold sentence, the mark stands
  between the period and the space, and a reader that keeps the mark joins two sentences
  into one. **The cases came first and they bite**: against the unrepaired rule they failed
  5 of 27. **Two live mutations prove the failing direction.** A third record, the entries
  of `docs/CHANGELOG.md`, added to the shipped rule kills 2 cases, and one failure reads
  `the exemption reaches these documents outside the two records: ['docs/CHANGELOG.md']`. A
  blanket item that exempts any file whose name holds the word `changelog` kills 4 cases.
  Each mutation was restored and the 27 cases are green after each restore. **A self-review
  found a third widening and two cases now close it.** The first form of the reader kept the
  first path of an item alone, so the item
  that names the entries of `CHANGELOG.md` and `docs/CHANGELOG.md` reported nothing, and the
  exemption reached a third document. `exempt_records` now returns one record for each path of an
  item. **A case measures the two records, and it measures no other document of this
  repository.** The entries of `CHANGELOG.md` hold 191 sentences past the limit and the
  `## Changelog` table of the specification holds 787, so the exemption does work. Both
  counts include the entry and the row of this round. `.claude/rules/ste.md` holds
  no such sentence, and a case reads that file against the limit it states. **A sweep that
  measured every sentence of every page is separate work, and this ruling orders none.**
  Every other measurement here runs on a document the case writes. **A worker's self-review
  that reaches a Changelog row's
  sentence length now reads the exemption and records nothing.** #393 raised the second such
  finding and this round ends them. No file under `ja4plus/` changes and no fingerprint
  moves.

- **The exemption of the writing standard covers rule 3 as well as rule 1** (#502).
  Round 190. Rule 3 of `.claude/rules/ste.md` reads `One topic per paragraph, six
  sentences at most.` The self-review of #484 found its own Changelog row past that limit,
  and that finding is correct against the letter of the rule. **One row records one round,
  which is one topic**, so the sentence count of a row follows from how much that round
  measured. **The user ruled on 2026-08-10 that the exemption widens to rule 3 for the same
  two records**, the entries of this file and the `## Changelog` table of
  `docs/specs/spec.md`. #457 exempted rule 1 on that same reason and this round repeats it
  for rule 3. **The exemption covers rule 1 and rule 3, and it covers no other rule of the
  standard.** A read of 2026-08-10 reports 178 of the 190 rows of the specification table
  past six sentences, and 113 of the 136 entries of this file past six, so the exemption
  does work. Both counts include the entry and the row of this round. The section of the
  standard is now `## The exemption` rather than `## The one exemption`, and it names the
  rules it covers, the fourteen rules that reach both records, and the two rulings by
  issue. The checklist of the standard gains one item for the paragraph limit.
  **The reader holds the section against the numbered rule list rather than against a
  transcribed count.** `standard_rules` reads the 16 rules of `## The rules`, `exempt_rules`
  and `rules_that_reach_the_records` read the two placement sentences, and `rule_failures`
  reports five states: a rule set below the floor of 16, a covered set that is not rule 1
  and rule 3, a rule the section places on both sides, a rule the section places nowhere,
  and a rule the section names that the standard states nowhere. **A rule this project adds
  later therefore needs a reading before it ships.** `uncovered_failures` measures the
  exempt region of each record under every rule the exemption drops, so a record that
  breaks an uncovered rule fails a case. `paragraphs` and `record_units` read one entry and
  one table row as one paragraph. **A list is not a paragraph**, so the paragraph reader
  parts one item from the next, and a reader that joined them would report the 16 rules of
  the standard as one paragraph of 16 sentences. **The cases came first.** The 51 cases of
  `tests/test_changelog_sentence_exemption.py` failed 17 against the writing standard of
  the base commit, among them
  `test_the_exemption_covers_rule_one_and_rule_three`, which read
  `the ruling exempts the rules [1, 3], and the exemption covers []`. **Five mutations of
  the shipped standard prove that the cases bite in the failing direction**, and each one
  runs inside a case rather than against the working tree: an exemption that drops rule 3
  reports every long entry and every long row, an exemption that drops rule 1 reports every
  long sentence, an exemption that names rule 2 on both sides fails the placement, and an
  exemption that places rule 2 on neither side fails it too. `mutated_rule` refuses a mutation that matches no
  span, because a mutation that matches nothing proves nothing. **An aggregate over an empty
  set passes**, so the rule floor of 16 and the document floor of 40 each carry a case that
  feeds the reader nothing. **No other prose loses rule 3**: the standard itself, and a page
  outside the two records, each hold the paragraph limit under a case. **No file under
  `ja4plus/` changes and no fingerprint moves.** The unit suite reports 3974 passed, 4
  skipped and 8 xfailed, and the conformance suite reports 1532 passed, 143 skipped and 134
  xfailed, which are the three counts the base commit reports. **Coverage holds at 94%**
  with 4292 statements and 273 misses, which are the counts the base commit reports.
  `ruff check`, `ruff format --check` and `mypy --strict ja4plus/` each report no issue.

- **A member pull request reaches the round-entry check, and the runner reads its change
  set** (#438). Round 193. **The finding that outranks the rest of this round is that the
  check passed by construction.** The base-branch filter of `.github/workflows/test.yml`
  read `branches: [master, dev]`, and that filter matches the base branch of a pull request,
  so the only pull requests that reached the `test` job were the batch pull request and the
  promotion. A batch pull request reads its change set against the tip of `dev`, and every
  member of a batch has already recorded a round, so the check found an entry whatever one
  member did. **The member pull request is the change set the check exists to refuse, and
  the filter kept it away from the job.** The user ruled on 2026-08-10 that the filter
  widens, and it now reads `branches: [master, dev, "batch/**", "epic/**"]`. **The widened
  filter costs no run that the batch model saved**, because a member commit ends with a skip
  keyword and #459 measured that such a commit creates no run for any event. A keyword-free
  head is the one head that now starts one. `.claude/rules/batch-gate.md` gains the section
  `## Which pull request creates a run`, which states the two conditions that each stop a
  run, and it states this shape so that a reader holds the next check against it. #429 built
  `tests/test_round_entry_existence.py`, which fails a change set that edits a tracked file
  and records no round. **That case also skipped on every job of
  `.github/workflows/test.yml`, so it guarded the local gate of a worker and it guarded no
  pull request.** The
  `actions/checkout` step of that workflow names no `fetch-depth`, so it makes a clone of
  depth 1. That clone carries no `origin/dev` ref and no history behind the checked-out
  commit, and `git merge-base` fails on it. **The `test` job now fetches the base commit of
  the pull request at depth 1 and writes it into the `ROUND_ENTRY_REFERENCE` environment
  variable.** `environment_reference` reads that variable, `named_commit` resolves it
  against the repository, and `reference_commit` prefers it over the merge base. A name the
  repository cannot read reads as no name, so a stale value leaves the local gate of a
  worker exactly as it is. **`git diff` and `git show` read a commit that no history
  connects to `HEAD`, and `git merge-base` does not.** A diff compares two trees, so one
  extra commit is the whole requirement. A read of 2026-08-10 against a clone of depth 1
  reports that the diff and the show each answered and that `git merge-base` exited 1.
  **The measured cost decided the reading.** A clone of depth 1 holds 14844 KB, the extra
  fetch of one commit raises it to 15452 KB, and `fetch-depth: 0` raises it to 18728 KB, so
  this step costs 608 KB against 3884 KB on each of the six jobs of the matrix. The
  `fetch-depth: 0` cost also rises with every commit the project makes, and the cost of one
  commit does not. **#438 declined a second fetch of `dev` at depth 1 on a measurement**,
  because two shallow histories share no commit and `git merge-base` fails between them, so
  the case would skip exactly as before. **The base commit is a stricter reference than the
  merge base with `dev`**, because it reads the change set of one pull request rather than
  the change set of a whole integration branch. A push event carries no base commit, so the
  case skips there, and a push to the integration branch has no change set to read. **The
  fetch writes the ref `refs/ja4plus/round-entry-base`, because a commit that no ref reaches
  is unreachable.** A bare `git fetch origin <sha>` writes `FETCH_HEAD` and no ref, and a
  read of 2026-08-10 on a clone of depth 1 reports that the ref form survives
  `git gc --prune=now` and that `git diff` and `git show` still read the commit after it.
  **The self-review raised `continue-on-error` on the fetch step and #438 declined it**,
  because a failed fetch leaves the variable empty, the case skips, and a green job over a
  silent skip is the failure this round exists to remove. **The expression reaches the
  `env` block and never the `run` block**, because an expression inside a shell command is
  a script-injection path. **Twelve
  new cases hold the reading, and two of them hold the widened filter and the section of
  the rule file.** The self-review also found that `named_commit` rested on
  its one caller to drop the space around a name, and the reader now drops it itself. Two
  of the ten build an orphan branch, which reproduces the
  runner state where `git merge-base` reports nothing and the diff still answers, and two
  read `.github/workflows/test.yml` for the fetch step. **The cases came first**, and
  `test_the_test_job_fetches_the_base_commit_of_a_pull_request` failed against the workflow
  of the base commit with
  `AssertionError: assert 'BASE_SHA: ${{ github.event.pull_request.base.sha }}' in 'name: Tests\n\n# ...'`.
  **The runner read the check in both directions, on one pull request that landed in no
  branch.** The user approved one deliberately red pull request for this proof and no other
  issue of this project may open one. #520 targeted `batch/510-dry-run-and-gates`, it
  targeted neither `dev` nor `master`, and each of its two heads carried no skip keyword.
  **A green run alone proves nothing here**, because the case skipped before this round and
  a skip is not a pass. Head `8702322` edited three tracked files and recorded no round, and
  run https://github.com/Crank-Git/ja4plus/actions/runs/31402557575 concluded `failure` with
  `tests/test_round_entry_existence.py::test_the_change_set_of_this_branch_records_a_round`
  reported as `FAILED` rather than `SKIPPED`. The assertion read
  `the change set holds these paths outside the two records: .claude/rules/batch-gate.md, .github/workflows/test.yml, tests/test_round_entry_existence.py. CHANGELOG.md holds 105 round entries against 105 at the reference commit`.
  Head `ecd1677` added the entry and the row and changed nothing else, and run
  https://github.com/Crank-Git/ja4plus/actions/runs/31403217183 concluded `success` with the
  same case reported as `PASSED` on all six jobs of the matrix. #520 is closed and its
  branch is deleted. **GitHub read the widened filter from the merge commit of that pull
  request and not from the base branch, and the run itself is that measurement.**
  `batch/510-dry-run-and-gates` carries the old filter, and the run started anyway, so a
  filter change takes effect inside the pull request that carries it. The documentation
  states the same thing of `pull_request_target`: `This event runs in the context of the
  default branch of the base repository, rather than in the context of the merge commit, as
  the pull_request event does.` **#519 measured the older filter before the ruling**, with a
  keyword-free head into the same integration branch, and the provider held no run for it
  after 150 seconds. No file under `ja4plus/` changes and no fingerprint moves.

- **JA4TS reaches a FoxIO reference value** (#515). Round
  196. The conformance audit of 2026-08-10 read JA4TS as the one method of twelve that
  reached no FoxIO-produced expected output. It stood on transcribed prose of a file FoxIO
  deleted, plus a capture this project writes itself, and a self-generated capture proves
  the implementation against itself. **The finding that outranks the rest of this round is
  that this project recorded a wrong measurement, and that record is what hid the
  reference.** The table `The search for a reference value` in `docs/specs/foxio/JA4T.md`
  read `No ja4t value and no ja4ts value` for `wireshark/test/testdata/`. **That directory
  holds 118 `ja4.ja4t` values and 58 `ja4.ja4ts` values, in 24 of its 37 files.** The
  earlier search read the key `ja4t`, and the FoxIO Wireshark dissector writes the key
  `ja4.ja4t`, so the search matched nothing and the reader wrote a negative result.
  `## The search for a JA4TS reference value` in `docs/specs/spec.md` records every source
  this round read and what each one returned, so no later reader repeats the search.
  **`tests/foxio_vectors/wireshark_expected/` rises from 2 files to 26**, and new file
  `tests/test_foxio_wireshark_ja4ts.py` compares all 58 values. **52 match byte for byte
  and 6 reach the register.** The dissector names a frame rather than a stream, so the
  reader takes the frame out of the capture, reads the address pair and the port pair of
  that packet, and counts the occurrence in frame order. **A tunneled capture needs the
  `ja4plus` import before the read**, because `ja4plus` loads the scapy contrib layers that
  dissect ERSPAN, VXLAN and Geneve. A read of 2026-08-10 reports `gre-erspan-vxlan.pcap`
  frame 2 as `Ether / IP / GRE / Raw` without that import and as a chain that ends in `TCP`
  with it. **All 6 registered values are the RST decline that R13 of
  `docs/specs/foxio/JA4T.md` already records**, and #246 owns each one. The dissector writes
  a second JA4TS value on a RST packet of a connection with no delay, that value repeats
  the value the SYN-ACK produced, and `.claude/rules/conformance.md` declines a value that
  describes no packet of its own. **The decline stays proven rather than asserted.**
  `TestTheDifferencesAreTheRecordedResetDecline` reads the TCP flags of each of the six
  frames as `R`, reads each value against the value of the first SYN-ACK of that stream,
  and reads the `ja4plus` value count of the stream. **New directory
  `tests/foxio_vectors/zeek_expected/` holds all seven Zeek baselines**, which
  `docs/specs/foxio/zeek.md` asked a later issue to commit. New file
  `tests/test_foxio_zeek_ja4ts.py` compares 9 of their 10 JA4TS values, and `ja4plus`
  produces all nine. **The tenth is barred and the bar is measured.**
  `zeek/ja4t/main.zeek:66-68` returns an empty option record when the link layer is not
  Ethernet, the link type of `ipv6.pcapng` is `DLT_NULL`, and the Zeek baseline writes
  `65535_00_00_00` where `ja4plus` writes `65535_2-1-1-4-1-3_1346_10`. **The FoxIO
  Wireshark dissector writes the `ja4plus` value for that same connection**, so a second
  FoxIO implementation corroborates the bar and it rests on no reading of this project.
  **`tests/compare_zeek_baselines.py` ran by hand until this round and no gate read it**,
  because it needed a `FoxIO-LLC/ja4` checkout that a worktree holds none of. It now reads
  the committed baselines when it gets no path, and `TestTheCommittedBaselinesRunAsAGate`
  states the counts of the whole comparison. **The run against the committed copy reads 98
  rows, 63 matches and 35 differences, which are the three counts the run of #327 measured
  against a checkout**, so the committed copy reproduces the reference.
  `tests/conformance_index.py` gains the JA4TS fingerprinter, and `REPORTED_METHODS` in
  `tests/test_spec_validation.py` names neither JA4T nor JA4TS, so the addition adds no case
  there. **The cases came first**, and the ten comparison cases of
  `tests/test_foxio_zeek_ja4ts.py` failed against the base index with
  `assert () == ('65535_2-1-1-4-1-3_1346_10',)`. **One mutation of
  `ja4plus/fingerprinters/ja4ts.py` proves that the comparison bites, and the mutation was
  restored.** `return prefix + "x" + _part_e(packet, tracker, prefix)` in place of
  `return prefix + _part_e(packet, tracker, prefix)` moves every JA4TS value and no value
  of another method. It kills 62 cases: the 52 Wireshark comparisons, the 9 Zeek
  comparisons and the one case that reads the `ja4plus` value of the barred row. The six
  registered cases stay `xfailed` under it, which is correct, because a mutation moves no
  declined value onto the dissector value. **The self-review found one gap and it belongs
  to the FoxIO material.** A second mutation, of the delay-list separator from `"-".join`
  to `",".join`, killed no case of either new module, because no value of either source
  carries more than one delay. No capture of the vector set holds a connection the server
  answered three times, so `tests/test_ja4ts_part_e.py` keeps the constructed cases that
  measure the separator, the rounding rule and both bounds.
  `docs/specs/foxio/JA4T.md` records the reading as a warning. `tests/download_test_vectors.py` fetches
  and validates both new file sets and it rewrites `tests/foxio_vectors/NOTICE` with them,
  so a refresh at a newer commit carries them. A baseline that names no column and a
  baseline that holds no data row each fail the refresh. **No file under `ja4plus/` changes
  and no fingerprint moves.** `tests/foxio_deviations.json` rises from 134 keys to 140 and
  the conformance suite rises from 134 `xfailed` to 140, so the register invariant holds on
  both sides. The conformance suite reports 1635 passed where it reported 1532, and 143
  skipped on both.

- **The prose names the statistics thread by its controlled term** (#441). Round 183. The
  `## Terms` table of `docs/specs/spec.md` rejects the word `reporter` for the statistics
  thread, and the prose of the package used `the reporter` throughout. The self-review of
  #371 found the disagreement and declined the repair, because a repair inside that diff
  would have stood `the reporter` and `the statistics thread` in adjacent sentences of one
  paragraph. **The user ruled on 2026-08-10 that the prose changes and every identifier
  holds its name.** `.claude/rules/ste.md` exempts an identifier from the standard, so
  `StatisticsReporter`, `report_statistics` and `TheReporterWritesOneLinePerInterval` keep
  their names. **A rename of a published name is a breaking change this ruling does not
  make**, and the two published names reach a caller. **A dated record of a past
  measurement is quoted, not rewritten.** The Changelog rows of #55, #369 and #371 each
  name the rejected word, this round read all three, and it leaves all three exactly as
  they read. **The case is worth more than the edit, so the case came first.** New file
  `tests/test_statistics_thread_term.py` holds 283 cases at this commit. `rejected_words` reads the
  fourth column of the `## Terms` row, so a change to the row changes what every case
  forbids, and a case fails where the row stops rejecting the word. Two parametrized cases
  read the Markdown corpus of `git ls-files '*.md'` and the Python corpus of
  `git ls-files 'ja4plus/*.py' 'tests/*.py'`. The Markdown corpus holds
  `docs/specs/spec.html` beside the Markdown pages, because a writer edits that page by
  hand. `python_prose` of
  `tests/test_documented_method_count.py` extracts the comments and the docstrings of a
  Python file, so no line of code reaches a case. **The reader reads a whole word alone**,
  so no part of a compound identifier reaches a case, and six exempt identifiers hold that
  boundary. **It drops every fenced block and every code span first**, because the
  standard reproduces an identifier verbatim. **The reader drops a code span one line at a
  time**, because a search over a whole page pairs a backtick of one line with a backtick
  far below it. **An aggregate over an empty set passes**, so each corpus carries a floor
  and a case proves the floor fails a corpus of no file. `readable_prose` cuts
  `CHANGELOG.md`, the `## Changelog` table of the specification and the `## Terms`
  section, which is the authority the cases read. **The cases bite**: against the
  unrepaired prose they failed 3 cases and named `docs/api_reference.md`,
  `ja4plus/watch.py` and `tests/test_watch_statistics.py`. **This round read each paragraph
  whole after the change, and not line by line**, which is the defect rule 7 names. The repair
  removes 24 prose occurrences of the rejected word, across the docstrings of
  `ja4plus/watch.py`, one table cell and one paragraph of `docs/api_reference.md`, and the
  docstrings and the comments of `tests/test_watch_statistics.py`. Seventeen of them now
  read `the statistics thread`. The other seven read `the thread` or a pronoun, where the
  full term would repeat inside one sentence. One message of an assertion reads the term
  too. **A string literal that is no docstring reaches no case**, so that message is a
  hole this module records rather than closes. **The row rejects `timer` and `ticker`
  beside `reporter`, and no case forbids either one.** Two feature pages state that
  eviction runs on packet arrival and on no timer, each sentence names a general mechanism
  rather than the statistics thread, and the ruling names `reporter` alone. No file under
  `ja4plus/fingerprinters/` changes and no fingerprint moves.

- **The package prose counts fingerprinters where it counted methods** (#484).
  Round 184. Eight comments and docstrings under `ja4plus/` stated the count of
  fingerprinter classes as a count of methods. **FoxIO publishes twelve methods and this
  project implements eleven.** `JA4LFingerprinter` writes `JA4L-C=` and `JA4L-S=`, so ten
  fingerprinter classes carry eleven methods, and a count of classes read as a count of
  methods reads one short. #387 records the measurement and #450 built the reader.
  **This round re-measured the eight places rather than trusting the list.**
  `python_prose` and `class_counts_of_methods` of
  `tests/test_documented_method_count.py` report `ja4plus/__init__.py:113`,
  `ja4plus/cli.py:160`, `ja4plus/fingerprinters/base.py:76` and
  `ja4plus/processor.py:124`, `:264`, `:283`, `:295` and `:332`. Every line number of
  the issue holds. **The corpus came first, and it made the failure real.**
  `python_sources` read `tests/` alone, so no case reached the package. It now reads
  `ja4plus/` beside `tests/`, and
  `test_no_python_file_states_the_count_of_classes_as_a_count_of_methods` then failed
  4 of 4 new cases, one for each file, with
  `AssertionError: ja4plus/processor.py holds ['ten methods'], and ten counts the fingerprinter classes rather than the methods they carry`.
  **The suite alone meets `PYTHON_SOURCE_FLOOR`, so the package carries its own floor.**
  A read of 2026-08-10 counts 203 files in the corpus, 31 under `ja4plus/` and 172 under
  `tests/`, against a floor of 120. A corpus that dropped the package would meet that
  floor and read no package file. `PACKAGE_SOURCE_FLOOR` reads 25 and
  `test_the_python_corpus_holds_the_package` holds it. That case fails on the
  un-widened reader with
  `AssertionError: the corpus holds 0 package files, below the floor of 25, so a case over it proves little`.
  **`ProcessorStats.method` keeps its name, its docstring and every value it holds.** It
  is a published output field, a rename of one is a breaking change, and #450 records
  that the decision is the user's. **The Terms table decides each word.** `method name`
  names the lowercase token, `fingerprinter` names the class, and the report of
  `Processor.stats` holds one entry for each of the ten fingerprinters. **This round read
  each paragraph whole after the change, and not line by line**, which is the defect rule
  7 of `.claude/rules/ste.md` names and which raised #441. The `Processor.stats`
  docstring therefore reads `fingerprinter` in all four of its paragraphs, where two of
  them had rotated between `fingerprinter` and `method` for one thing. **The diff under
  `ja4plus/` touches comment and docstring lines alone.** No statement changes, no
  fingerprint moves, and the conformance counts hold.

- **One pass at the batch gate assigns every round number of a batch** (#482). Round 175.
  The project manager assigned a round number at each sub-merge. A sub-merge is an event of
  one batch, and the round sequence is global to the repository. One live integration branch
  hides that, because it is then the only writer. **Two live branches make the assignment a
  race**, and the project manager measured it on 2026-08-10 at the sub-merge gate of #456:
  `batch/470-sweep-tools-and-shard-bug` held 171 rows and assigned 168 to 171, while
  `batch/476-count-repairs` started from a `dev` of 167 rows and reported
  `the Changelog holds 169 rows and its highest round is 173`. **Neither member was at
  fault and the merged state of each member was correct.**
  `.claude/rules/batch-gate.md` now states where the assignment happens. One pass on the
  integration branch assigns it, immediately before the batch pull request, when the row
  count of `dev` is fixed. A member writes the literal `TBD` in both records and keeps it
  through every sub-merge. **One integration branch at a time also removes the race, and
  this project declines that order**, because it costs the concurrency the batch model
  exists to provide. **The rule alone leaves a shape that no case could read.**
  `row count == highest round` passes on a table that carries 168 twice and 170 nowhere.
  The count and the maximum both still read right under the wrong pairing.
  `tests/test_specification_changelog.py` gains
  `test_the_changelog_assigns_every_round_from_one_to_the_row_count`, which requires the
  rounds 1 to the row count, each on one row. **The shipped page proves the measurement,
  and a case keeps it.** A copy of `docs/specs/spec.md` whose round 170 reads 168
  failed the new case with
  `these round numbers open more than one row: [168]` and `these rounds from 1 to 171 open no row: [170]`,
  and `test_the_changelog_row_count_equals_the_highest_round_number` passed on that same
  page. `test_the_row_count_rule_passes_on_a_table_that_repeats_a_round` holds that
  measurement so that no later reader takes the older rule for a complete one.
  **A gap alone raises the maximum above the count**, so the older rule reads a pure gap.
  The shape that hides from the older rule carries a repeat beside the gap.
  **An aggregate over an empty list passes**, so the reader reports a table from which it
  read no numbered row. `MINIMUM_ROWS` holds the second floor at 124. Five more cases drive
  the reader over five fixed tables. One table repeats a round and one holds a gap. One
  assigns each round once, and one names no numbered row at all. One carries four numbered
  rows and two rows that read `TBD`, which an integration branch always carries and which
  stays legal.
  No file under `ja4plus/` changes and no fingerprint moves.

- **The batch-gate rule states the branch protection the provider now holds** (#480).
  Round 174. #459 wrote the protection section of `.claude/rules/batch-gate.md` from a read
  of 2026-08-09, which returned `404`, `Branch not protected`. #468 turned the rule on, so a
  reader who followed that wording concluded that nothing at the provider refuses an ungated
  merge. **This round re-took the measurement rather than quoting the issue body.** A read of
  2026-08-10 returns `200` with eleven required contexts, each carrying `app_id` 15368, and
  `gh api repos/Crank-Git/ja4plus/rulesets` returns `[]`. The eleven names match the eleven
  the file already listed, so no name moved, and no context reads `build` or the bare `test`.
  The reading agrees with the issue body on every field. **The section is renamed to
  `The provider refuses an ungated merge`**, because the earlier heading named a shape the
  repository did not hold. **A dated record of a past measurement is quoted and not
  rewritten**, so the 2026-08-09 sentence stays in the file as a quotation under a paragraph
  that marks it superseded, beside a table that holds both dates. **The same call returned
  two limits and the file states each one.** `enforce_admins` reads `false`, so the rule
  binds a contributor and binds no repository administrator, and an administrator merges past
  the eleven contexts with no run at all. `strict` reads `false`, so a branch merges where it
  is behind `dev`, and that reading suits the batch model: `strict: true` would demand that
  every integration branch take `dev` again after another batch lands, and the run that
  proved the batch would then not be a run of the head. `python -m tests.batch_gate --pr
  <number>` stays in the procedure, because it reads the same condition before the merge
  rather than at it. **A case reads the claim against the provider, because prose carries no
  other gate.** New file `tests/test_batch_gate_protection_rule.py` holds 93 cases.
  `protection_reading` runs `gh api repos/Crank-Git/ja4plus/branches/dev/protection`, and it
  returns nothing where the host holds no `gh`, where the command exits non-zero, or where
  the body is no JSON object. **Where the call cannot be made a live case skips, and it does
  not pass**, which `test_the_live_context_case_skips_where_the_provider_returns_no_reading`
  proves by driving the live case with a refused call and requiring the skip. **Every live
  case reads its floor before it reads the provider**, so a file that lists no context fails
  rather than comparing two empty sets. **The sweep reads a shape and no phrase.**
  `superseded_claims` pairs the term `required status check` with a negation over six
  spellings, and `readable_text` cuts a quotation, a paragraph that marks itself superseded,
  and the `## Changelog` section that quotes round 165. **An aggregate over an empty set
  passes**, so a case requires the file set to name both `.claude/rules/batch-gate.md` and
  `CLAUDE.md`. **The cases were written first and they bite**: against the unrepaired file
  they failed 18 of 59, and the sweep named exactly one document. **Two defects of the
  section reader were found by that first run and each is closed.** The reader ended a
  section at the next heading of any level, so a `###` subsection cut the list of check names
  out of the body. It then read `#468 turned the rule on` as a first-level heading and
  returned one paragraph, because a heading needs a space after its `#` characters and an
  issue reference does not. Three cases now hold the reader in both directions. **A
  self-review drove the sweep with fifteen candidate sentences and eight reached no match**,
  among them `The repository lacks a required status check.`, ``The branch `dev` is
  unprotected.`` and `Nothing at the provider refuses an ungated merge.` The pattern now
  reads three shapes: a check term paired with a negation, a sentence that states the
  provider refuses nothing, and a sentence that calls the branch unprotected. Nine evasions
  and four controls became cases, and the four controls are true sentences of the repaired
  file that the widened pattern reports nowhere. Against the unrepaired file the sweep now
  reports two statements where it reported one. **Two
  mutations prove the live cases discriminate.** Adding `build` to the listed names and
  writing `` `strict` reads `true` `` killed five cases, among them both provider cases, and
  deleting the superseded record killed two. Each mutation was restored. **No sentence of
  `CLAUDE.md` rested on the superseded reading**, which the sweep measures rather than
  asserts. No file under `ja4plus/` changes and no fingerprint moves.

- **Every statement of the vector-fallback rule names the reader the rule needs** (#477).
  Round 172. Round 49 corrected the rule on 2026-08-08: the fallback needs an image that a
  person read and found ambiguous, and an image nobody read is not a license to use it.
  `.claude/rules/external-apis.md` and `.claude/rules/conformance.md` carried the correction
  and three pages kept the superseded premise, which gives the decision to the
  expected-output files and names no reader. **The issue reported one occurrence and the
  sweep measured three.** `docs/specs/spec.html` held one in its `Open, but not blocking`
  card, 118 lines below the corrected form in its own `01 — Spec conformance` card, so the
  page contradicted itself. `docs/specs/features/01-spec-conformance.md` held one in its
  `Behaviour rules` list, and `docs/implementation_notes.md` held one in the paragraph that
  states why the file exists. All three now state the form
  `.claude/rules/external-apis.md` states. **The issue also stated two line numbers that a
  re-measurement disproved.** It named `docs/specs/spec.html:444` and `:316`, and the base
  commit `17858bf` carries the two statements at `:436` and `:317`. **The case reads a shape
  and no phrase**, because #211 and #449 each proved that one forbidden phrase guards one
  spelling. New file `tests/test_documentation_fallback_rule.py` holds 48 cases.
  `fallback_statements` matches a condition about an image that settles no question, bound
  to a sentence that gives the decision to the expected-output files, in four word orders.
  It then reports whether a reader premise stands inside a window of 600 characters before
  the statement and 200 after it. **A rewording that drops the reader therefore fails, and
  the words it chooses do not matter.** Twenty-two spellings of the superseded rule reach
  the reader, six spellings of the corrected rule pass it, and ten control sentences that
  name the fallback for one transcription rule reach no case. **An aggregate over an empty set
  passes**, so six pages are named and each one holds a statement the reader finds. **A
  dated record of a past measurement is quoted and not rewritten.** Round 49 of the
  Changelog table of `docs/specs/spec.md` records the superseded wording word for word, and
  the row of this round quotes the sentence this round corrects. `readable_text` cuts that
  section, and one case reads the cut in both directions. **A self-review drove the reader with
  sentences it had not seen.** It found seven evasions and two false reports. The evasions
  were the conjunctions `because`, `since`, `given that` and `unless`, a semicolon, the
  word `means`, and a passive sentence, so the pattern now needs no conjunction at all and
  it reads `decided by the expected-output files`. The false reports were a rendering
  fallback of an image and a sentence about a slide deck, so `REQUIREMENT_FORM` names the
  vector fallback and `AMBIGUOUS_IMAGE_FIRST` needs a verb of decision after a bare
  `vector`. Six evasions and two controls became cases. **The cases were written first and
  they bite**: against the unrepaired corpus they failed 2 of 48, and the failure named all
  three pages. No file under `ja4plus/` changes and no fingerprint moves.

- **The document set of the count cases reads the tracked file list** (#473). Round 173.
  `tests/test_documented_method_count.py` built `DOCUMENTS` from a walk of `docs/`,
  `.claude/`, `tests/` and the repository root. **The agent harness places a worker worktree
  at `.claude/worktrees/agent-<id>`, and that worktree is a whole checkout**, so the walk of
  `.claude/` read every document of every live worker. The reading counted the host and not
  the commit. **The cases passed on such a checkout, because a worktree holds a valid copy
  that agrees with the rule.** That is the shape this project records more than eighteen
  times: a comparison whose result does not depend on the thing under test. A measurement of
  2026-08-10 inside a worker worktree reports 153 collected cases with no worktree page
  present and 156 with one page of one worktree present, and two of the three extra cases
  failed on that page.
  **`documents()` now reads `git ls-files -z '*.md'`.** That list names the tracked pages
  alone, and it names no worktree copy, no ignored file and no build output.
  `tests/mutation_sweep.py` already carried this correction for its module list. **In a
  default git pathspec `*` crosses `/`**, so the one term reaches every depth and its plain
  reading equals what it matches. `FR-pre-release-validation-16` and
  `.claude/rules/conformance.md` state the rule that #436 repaired. A read of 2026-08-10
  reports three counts: `git ls-files '*.md'` lists 59 files, `git ls-files '**/*.md'` lists
  56, and `git ls-files ':(glob)*.md'` lists 3. **The tracked list and the walk name the same
  59 pages on a clean checkout**, so the runner reads the set it read before.
  **The repair is proven in both directions.**
  `test_the_reader_names_no_markdown_page_of_a_worktree` writes one page below
  `.claude/worktrees/`, and it removes the directory it created and no other. It fails
  against the walk with
  `AssertionError: .claude/worktrees/issue-473-qnt_uybr/docs/copy.md reaches a parametrized case`.
  Nine anchor cases name one page of each depth and one page of each root, and
  `test_the_anchor_set_fails_a_reader_that_names_one_depth_of_one_directory` proves the
  anchor set fails a reader that drops a root. **A floor fails the reader that names no
  document**, because an aggregate over an empty set passes. The collected count of the file
  reads 166 with a worktree page present and 166 with none. New `FR-documentation-16` and
  its four parts state the rule. No file under `ja4plus/` changes and no fingerprint moves.
- **A mutation of a module body keeps a reader in the cover rule** (#433). Round 169. Step 2
  of the cover procedure in `.claude/rules/conformance.md` subtracts the lines the import
  runs. Every mutation of a module body then lost the case that reads it, and the cost rule
  held the cheapest test file. #414 measured the outcome on `ja4plus/__init__.py`: the cover the cost
  rule builds is `tests/test_parity.py`, that sweep reads 1 killed and 31 survived, and all
  25 entries of `__all__` survive it.
  **The defect follows from the subtraction of step 2 and not from the cost measurement**,
  because that subtraction removes the whole line class at once. New step 4 names a reader by the value
  rather than by the cost. New file `tests/mutation_cover.py` reads the names a module body
  binds and the identifier strings those statements build, and it names the test file whose
  own source holds the most of those tokens. The module body of `ja4plus/__init__.py` holds
  28 tokens, and the tool names `tests/test_public_interface.py` at 26 of them against 15 for
  the next file. **The cost is a run and not an estimate.** At commit `00a0c42`, over all 32
  mutations of that module, the repaired cover reads 26 killed and 6 survived in 48.0
  seconds, against 1 killed and 31 survived, and it leaves no survivor on the 25 entries of
  `__all__`. One sweep of the reader alone costs 39.9 seconds. **The rule states a fourth
  limit.** The reader kills a mutation of the value it reads and no other mutation of the
  module body, so `__version__`, `__author__` and `__license__` survive it and the record
  says so. **Two cases prove the prose prover in the failing direction.** The rule text with
  every line naming `tests/mutation_cover.py` removed fails the reader case. The rule text
  with every line naming a second count removed fails the cost case. A reworded step
  passes both, so a rewording defeats neither. **A floor case reads the ranked list**, because
  an aggregate over an empty set passes, and two more cases read a module body that binds
  nothing and a module body that no test file reads.
  `docs/mutation_settlements/414-interface.json` keeps the numbers #414 measured, because
  that record states the sweeps that ran. No file under `ja4plus/` changes, no file under
  `tests/foxio_vectors/` changes, and no fingerprint moves.
- **The image count of `docs/specs/spec.html` states the count the FoxIO inventory measures**
  (#449). Round 176. The page held two image counts. Line 316 read `Eleven of the twelve
  FoxIO methods carry no complete text specification`. Line 436 read `Seven of twelve FoxIO
  methods are specified only as images`, 120 lines below it. **A case existed to forbid the
  second sentence, and a missing article defeated it.**
  `tests/test_documentation_image_count.py` held the fixed phrase `seven of the twelve` and
  searched each line for it. The page writes `Seven of twelve`, so it carried the superseded
  count for 97 rounds while the case passed. **This round re-measured `technical_details/` at
  the pinned commit `27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8` rather than quoting round
  70.** The directory holds twelve files: three text files of 1567, 9153 and 278 bytes, and
  nine images. The upstream `README.md` lists twelve methods and embeds nine image links.
  Every byte count reproduces `docs/specs/foxio/README.md`, so eleven is the measured count.
  **The case now reads a shape and no phrase.** `image_count_claims` matches a count that
  binds to the word `method`, followed by a claim about an image or about a complete text
  specification. It reads the whole page with the line breaks removed, so a claim that a
  line break splits reaches it. **The number comes out of the inventory.**
  `measured_image_count` is the method count less the count of complete text
  specifications, and it reads both halves out of `docs/specs/foxio/README.md`. A case that
  restated eleven would pass on the day the inventory moves. **Sixteen spellings of the
  superseded count reach the reader, and each one is a case.** They include `Seven of
  twelve`, `seven of the twelve`, `7 of 12`, `Seven FoxIO methods`, `publishes seven methods
  as images`, `the count of FoxIO methods specified only as images is seven` and
  `image-only`. **Eight control sentences reach no wrong count.** They include the `7 of the
  12 moved values` of `docs/specs/foxio/JA4T.md`, the seven deleted text files of
  `docs/specs/foxio/README.md` and `All but one FoxIO method is specified only as an image`.
  The reader therefore matches a claim and not a page. **A self-review drove the first form
  of the reader with more than 40 candidate sentences.** It found fourteen evasions and one
  false positive. Six evasions became spellings of the case set, and the false positive
  became the two complement controls. **The module docstring records the six holes that
  stay**, among them a synonym of `method` and a claim further than 40 characters from the
  noun. **A dated record of a past measurement is quoted and not rewritten.** Round
  162 of the Changelog table of `docs/specs/spec.md` quotes the defective sentence word for
  word. `readable_text` cuts that section, and
  `test_the_reader_reads_the_quoted_count_of_a_changelog_round_and_a_case_does_not` reads
  the cut in both directions. **The cases were written first and they bite**: against the
  unrepaired page they failed 2 of 47. Five more cases hold the inventory against itself, so
  a table that loses a row fails before any page does. **One premise of the issue body is
  false and the measurement disproves it.** The body states that the two counts sit 60 lines
  apart, and its own table names lines 314 and 434. No file under `ja4plus/` changes and no
  fingerprint moves.

- **A case measures the count an acceptance criterion states** (#456). Round 177. Two criteria
  of `docs/specs/features/*.md` stated a count this repository contradicts. #393 measured both
  on 2026-08-09. **Both premises of the issue were stale, and this round measured each one
  again.** `git ls-files tests/foxio_vectors | wc -l` reports 90, and
  `docs/specs/features/00-foundation.md` stated 75. The issue reported eight files that hold
  the text `0.6.0`. `git ls-files pyproject.toml ja4plus/` reports seven, and a read of the
  whole repository reports 35. **The criterion of `docs/specs/features/09-release.md` states an
  end state, and it is not a stale count.** Four facts settle it. #67 is open. Its own
  acceptance criterion is the same sentence. `FR-release-1` states that the version appears in
  one place. The page carries criteria that name version 1.0.0, which is unreleased. A page of
  an unbuilt feature states what that feature will hold, so that criterion keeps its count. It
  now states plainly that #67 builds it. **The command of that criterion counts files and not
  declarations, and #67 needs that reading.** Two of the seven files declare the version. Five
  name it in prose that records the released behaviour. The command therefore reads six files
  after #67 removes one declaration. `docs/specs/features/09-release.md` now holds the table of
  all seven, and #67 owns the decision. **New file `tests/test_criterion_counts.py`.** It reads
  each measured criterion from its feature page, takes the count out of that sentence, and
  compares it against a measurement. A built criterion states the measured count. A pending
  criterion states a count this repository does not hold, so a case fails on the day #67 lands.
  **The count comes from the page and never from a copy inside the case.** A reader that held a
  copy passed against the stale 75, and the shipped reader fails against it. **Eight mutations
  prove the six cases discriminate, and each file was restored.**
    - The stale 75 fails the built case alone.
    - A criterion that loses its command fails the locator case and the built case.
    - The end-state marker without `#67` fails the naming case alone.
    - That marker deleted fails the naming case alone.
    - A pending criterion raised to seven fails the end-state case alone.
    - A parser that reads no criterion fails five cases.
    - A measurement that reads no file fails the floor case and the built case.
    - A reader that holds a copy of the sentence fails nothing, which is the counterfactual.

  **A comparison over an empty set passes, so both floors are present.** `MINIMUM_CRITERIA`
  reads 151, and `test_every_measurement_reads_at_least_one_file` requires one file from each
  measurement. The `Terms` table of `docs/specs/spec.md` gains `end state`, `built criterion`
  and `pending criterion`. No file under `ja4plus/` changes and no fingerprint moves.

- **The prose under `tests/` counts fingerprinters where it counted methods** (#450). Round
  178. The word `method` carried two meanings and the two counts differ. FoxIO publishes
  twelve methods and this project implements eleven. The processor drives ten
  fingerprinters, because `JA4LFingerprinter` writes both `JA4L-C=` and `JA4L-S=`.
  **The user chose the prose repair and declined the rename.** `ProcessorStats.method`
  keeps its name, its docstring and every value it holds. It is a published output field,
  so a rename of it is a breaking change and the user owns that decision. **The ten places
  the issue body names are all present, and one line number moved.**
  `tests/test_thread_safety.py:372` reads 373 today. Ten docstrings and comments across six
  files under `tests/` now count fingerprinters. The four docstrings and comments of
  `ja4plus/watch.py` take the same repair, under the ruling the issue thread records.
  **`tests/test_documented_method_count.py` now reads Python source, and it found three
  more places.** `python_prose` extracts every comment with `tokenize` and every docstring
  with `ast`. **A docstring of one line sits inside quotation marks.** `_unquoted` drops the
  whole of it, so a search of the raw source read nothing in it. Three of the ten places
  hold that shape. A case fixture reaches no case, because it is a string literal and no
  docstring. A
  case runs over each of the 166 Python files under `tests/`, and it failed on seven of
  them before the repair. `PYTHON_SOURCE_FLOOR` refuses a corpus that shrank, because an
  aggregate over an empty set passes. The `Terms` table of `docs/specs/spec.md` gains
  `method name`, and the `method` row and the `fingerprinter` row now state the two counts.
  The eight places that remain under `ja4plus/` are #484. **No fingerprint moves and the
  conformance counts do not change.**
- **A case reads every stated state-table count against a live `Processor`** (#453). Round
  179. `docs/specs/features/03-concurrency-safety.md` stated sixteen state tables, 47400
  remembered keys and 8.5 MiB, and `docs/api_reference.md` stated seventeen, 57400 and
  10.2 MiB. **The code holds seventeen**, and this round re-measured it rather than quoting
  either page: `sum(len(report.tables) for report in Processor().stats().values())` reads
  17. **The two other numbers rest on the table count**, so a repair of the count alone
  leaves both wrong. The remembered-key count is the sum of `max_entries` over the same
  tables, which reads 57400. 57400 keys at the 187 bytes #41 measured cost 10.2 MiB.
  **The state-bound table of the feature file lost a row, and that row is the whole
  difference.** #215 added `JA4TFingerprinter.connections` at 10000 entries and 600
  seconds. The table never gained the row. 47400 plus 10000 is 57400. **A count in
  prose that nothing measures goes stale on the day the code moves.** New file
  `tests/test_documented_state_table_count.py` reads the three numbers out of a live
  `Processor`. It compares every Markdown page of the corpus against them, and it reads the
  state-bound table row by row. **Four reversals prove the cases fail.**
  The removed `JA4TFingerprinter.connections` row fails the two table cases with
  `states the bound of 16 state tables, and one processor holds 17`. The superseded
  sentence restored fails three cases, one for each number. The same mutation on
  `docs/api_reference.md` fails two. **Floors refuse a reader that matched nothing**,
  because an aggregate over an empty set passes. Eleven more cases prove the readers take
  each wording and take no count of another thing. **A dated record keeps its
  numbers.** `readable_text` cuts `CHANGELOG.md` and the two recording sections of
  `docs/specs/spec.md`, so round 85 keeps fifteen tables, 46400 keys and 8.3 MiB. The
  #279 reading of 40200 entries across the seventeen state tables stands unchanged. The
  `Terms` table gains `remembered key`, because this repair counts them in three places. No
  file under `ja4plus/` changes, no fingerprint moves, and the conformance counts do not
  change.
- **The fingerprint move count of the migration page states the row count of its own table**
  (#398). Round 167. `docs/migration-0.6-to-1.0.md` stated six twice and its table held seven
  rows. #395 measured the difference and filed the issue rather than repair it. **The count
  lived in prose and no case read it.** #399 added a row to the breaking-change table of the
  same page and #401 corrected a citation of it, and neither edit moved either sentence.
  **The record already stated seven, so the page is the half that is wrong.** This file reads
  "That table holds eight rows. Seven of them move a value a tool may have stored". Round 139
  of the Changelog table of `docs/specs/spec.md` reads "plus seven fingerprints that move".
  Both are dated records of a past measurement, so both keep their text and the repair is in
  the page. **The trailing paragraph adds a value and it moves none.**
  `Processor.close_open_windows` emits every window a connection left open under #214, so a
  capture produces one more JA4SSH value than version 0.6.0 produced. A reader who counts
  that paragraph as a move reaches eight. The page now states the decision rather than leave
  it to the reader. #214 is a row of the fingerprint table of these notes and a paragraph of
  the page, so the two tables differ by exactly that one row. **Three new cases in
  `tests/test_release_notes.py` read each count against the table that carries it.**
  `test_the_migration_page_states_the_count_its_own_fingerprint_table_holds` reads the page
  against its own table and never against a second copy of the sentence. Round 143 records a
  citation case that compared two copies of one claim and passed on the error it exists to
  catch. **The floor bars a reader that finds no sentence**, because a
  comparison over an empty set of sentences passes, and `MINIMUM_MIGRATION_FINGERPRINT_ROWS`
  bars a table that an edit empties. **The self-review found this entry building the second
  copy that round 143 warns about.** The paragraph above quotes the live count sentence of
  these notes verbatim as evidence, the first form of the notes case searched the whole
  version section, and `re.search` takes the first match. The live claim would therefore go
  and the quote would answer for it. `_release_notes_introduction` reads the text above the
  first third-level heading, so the case reads the claim where it lives. **Fourteen mutations
  prove the three cases discriminate, and each was restored.** Either sentence back to six
  fails the count case alone. It reports
  `the migration page states ['Six'] fingerprints that move, and its own table holds 7 rows`.
  The deletion of either sentence, the deletion of both, and a rewording the pattern misses
  each fail the sentence floor. One row removed from the table fails the row floor. Every data
  row removed fails it with
  `the fingerprint table of the migration page holds 0 rows, and the floor is 7`. The decision
  sentence deleted fails the trailing case alone. The count of these notes moved to nine rows,
  moved to six moves, and deleted, each fails the notes case alone. **Two mutations prove the
  scope.** The live claim deleted while the quote above stands fails with
  `the release notes state no row count for their fingerprint table`. The live claim moved to
  nine rows fails with
  `the release notes state 9 rows of moved fingerprints, and their table holds 8 rows`.
  **This branch merged the integration branch at `b0bab60` and at `ab73bd6`**, because #459 and
  #455 landed after the branch left `d4a1305` and each round appends an unassigned row to the
  Changelog table. Each resolution keeps both rows, and the earlier row stands first.
  **The whole gate ran on this host after both merges**: the unit
  suite reports 2865 passed, 4 skipped, 8 xfailed and 114 subtests, coverage holds at 94 with
  273 lines missed of 4232 statements, the conformance suite reports 1532 passed, 143 skipped
  and 134 xfailed against the 134 keys of `tests/foxio_deviations.json`, `mypy --strict` finds
  no issue in 31 source files, and `ruff check` and `ruff format --check` pass. No file under
  `ja4plus/` changes and no fingerprint moves.

- **The FoxIO License 1.1 list of the README names every method it covers** (#388). Round 164.
  The list named JA4S, JA4H, JA4T, JA4TS, JA4L, JA4X and JA4SSH. It named neither JA4LS, nor
  JA4D, nor JA4D6, and this project builds all three under that license. **A published
  statement about another party's license is the user's decision.** #62 therefore measured the
  difference and changed nothing. The user ruled on 2026-08-09 that the list follows FoxIO's
  list. **The premise of the issue is that `License FAQ.md:5` names ten methods, and the
  source names twelve.** Read at the pinned commit
  `27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8`, that line names JA4S, JA4L, JA4LS, JA4H, JA4X,
  JA4SSH, JA4T, JA4TS, JA4TScan, JA4Scan, JA4D and JA4D6. **Two of those names reach no row of
  this list.** This project builds neither JA4TScan nor JA4Scan. The list therefore holds the
  names the user named, and it is a subset of FoxIO's. **Three FoxIO records at that commit
  disagree with each other.** This round records the three readings and chooses among them for
  nothing. `License FAQ.md:5` names the twelve above. `README.md:293` omits JA4Scan, JA4D and
  JA4D6. `LICENSE:3` spells the scanner `JA4SScan`, beside a `JA4E` that the other two never
  name.
  **The list now cites the document and the commit**, so a reader checks it against the source
  without a second measurement. **The license list is not the implemented set.** This project
  implements eleven methods, and JA4 is one of them. FoxIO publishes JA4 under BSD-3-Clause and
  not under the FoxIO License 1.1. JA4 therefore reaches the method table and reaches no row of
  this list. **The case parses the paragraph and never searches for a name.** `JA4L` is a
  substring of `JA4LS`, so a substring reader reports JA4L on a paragraph that names JA4LS
  alone. **The first form of the reader lost `JA4S` for the opposite reason.** An underscore is
  a word character, so Markdown emphasis hid the name from the word boundary. The reader now
  removes the emphasis characters first. **The case derives the expected set from the
  `Implemented` column of the README method table**, without the BSD-3-Clause method. A name
  that table gains therefore reaches the list or fails the case, and
  `tests/test_documented_method_count.py` holds that table to `ja4plus/`. **No transcription
  under `docs/specs/foxio/` carries the license list.** The transcriptions cover
  `technical_details/`, and `docs/specs/foxio/README.md` bars a copy of FoxIO material into
  this repository. No case here therefore reads the FoxIO document itself. **Both new cases were
  proved in both directions on this host.** The removal of JA4D6 from the list fails the set
  case alone. The deletion of the whole paragraph fails both cases. Each run restored the file
  it moved. No file under `ja4plus/` changes and no fingerprint moves.
- **A batch merge fails where the pull-request event created no run** (#459). Round 165.
  **The failure mode is not a missing run. It is an absent run read as a passed run.**
  `gh pr checks` writes "no checks reported", which refuses no merge, so a reader takes the
  absence for a pass. The batch merged then carries members whose cases never ran on Linux,
  because every member commit carries a skip keyword by design. **The cause is measured, and
  it is not the throttled webhook path the workflow comment named.** A skip keyword anywhere
  in a commit message creates no run for that commit. GitHub reads five keywords, matches the
  subject and the body, and reads no intent. The head commit `2a589ca` of pull request #444
  and the head commit `b593de5` of pull request #458 each held the line
  ``This commit carries no `[skip ci]`, so it is the head that starts the full run``.
  **The sentence that states the absence of the keyword is the keyword.** **The correlation is
  perfect across four heads.** The two heads that hold the keyword created no run, and the two
  control heads `ec697c0e` and `b21604ce` hold none and both created their runs.
  **All four observations of the issue re-measured true, and one premise re-measured false.**
  `gh run list` reports `workflow_dispatch` runs alone on both batch branches, both green, and
  it reports the push runs on `dev` after each merge. The premise that neither head commit
  carries the keyword is false, and that premise is what ruled the documented skip path out.
  **New file `tests/batch_gate.py` holds the condition**, and
  `python -m tests.batch_gate --pr <number>` reads it. The command exits 0 where every
  required workflow holds a terminal successful run at the head commit, and where every other
  run of that commit concluded `success`. It exits 1 on an absent run, on a run that has not
  finished, on any other conclusion, and on a failed read of the provider.
  **`.github/workflows/test.yml` is the one required workflow**, because it accepts every pull
  request into `dev` and it filters no path. `.github/workflows/docs-build.yml` filters four
  paths, so an absent run of it proves nothing, and a red run of it still refuses the merge.
  **New file `tests/test_batch_gate.py` holds 48 cases and every one failed before the module
  existed.** They cover an absent run, a run of another commit, a queued run, a run in
  progress, four terminal conclusions that are not `success`, a `skipped` conclusion, a re-run
  that passed after a failure, a failure after a success, a red run of the unrequired
  workflow, an abbreviated commit identifier, and the head commit message of both measured
  pull requests against both controls. **The empty required set carries a case of its own,
  because an aggregate over an empty set passes.** **The gate names the cause it cannot
  otherwise show.** Where a required run is absent and the head commit message holds a
  keyword, the failure names the keyword and this issue. It names no keyword where a run
  exists and failed, because a red run has a cause in its log.
  **The self-review found three defects in the first form of this gate and each is closed.**
  **The first is the fault this project records most often, and it reached the gate itself.**
  One workflow holds two runs at one commit where a push event and a pull-request event both
  reach it, and two runs can carry one creation time. `max` returns the first of several equal
  keys, so a green run listed before a red one made the gate report a pass. A measurement
  proves it: on the unrepaired reader the order `success, failure` reads `PASSED` and the
  order `failure, success` reads `REFUSED`, on one input. **The verdict rested on the order of
  the response.** The reader now breaks that tie toward a refusal, and it refuses both orders.
  **The second is a check name that names no check.** The rule file listed the six job names
  of `.github/workflows/test.yml` as the required checks. The `test` job runs a matrix, so the
  provider publishes one check for each combination, and a read of commit `b593de5` reports
  `test (ubuntu-latest, 3.9)` and five more. A required check named `test` would have matched
  nothing. The rule now lists the eleven names, and it bars the `build` check of the
  path-filtered workflow, because a required `build` would block every batch that touches
  none of its four paths. `test_the_rule_names_every_job_of_the_required_workflow` reads the
  `jobs:` keys against the rule file. **The third is a reader that tested a region it never
  found.** The two path-filter cases sliced the file on the text `pull_request:`, and a slice
  that landed wrong would have satisfied `paths: not in trigger` on a claim nobody read. The
  reader now takes the `on:` block by indent, and it raises where the region it took holds no
  `branches:` key. Against `.github/workflows/publish.yml` it raises
  `accepts no pull-request event` rather than returning a region.
  **A caller that passed the upper form of a commit identifier read an absent run**, so the
  comparison now folds the case and a fourth new case reads it. **The procedure reaches the
  loop and not an issue alone.** New file `.claude/rules/batch-gate.md` states it, `CLAUDE.md`
  names that file under `## Branch model`, and `.issue-flow.json` replaces the note that read
  "A batch pull request into dev starts a run, so provider continuous integration is the batch
  gate". **The strongest shape needs the user.**
  `gh api repos/Crank-Git/ja4plus/branches/dev/protection` returns `404` with
  `Branch not protected`, and `gh api repos/Crank-Git/ja4plus/rulesets` returns `[]`, so this
  repository holds no required status check. The token carries the `repo` scope and both reads
  returned a determinate answer, so this is a measurement and no stated limit. A change to
  branch protection changes the repository configuration, so the user makes it, and the rule
  file names the four steps and the eleven check names. **Two limits stand.** A run of the branch
  head is no run of the merge result, and this gate reads a run rather than the code. No file
  under `ja4plus/` changes and no fingerprint moves.
- **The built wheel carries the `ja4plus` package alone** (#455). Round 166.
  `docs/specs/features/09-release.md:156` requires the wheel to carry no file under
  `docs/`. `python -m build` on the base commit `d94d8c1` produced a wheel of 96 entries.
  56 of those entries lay under `docs/`. #393 measured that state on 2026-08-09, and this
  round re-measured both counts on its own base and read the same two numbers. **Two
  defaults produced the defect together.** A `pyproject.toml` project reads implicit
  namespaces by default, so `docs` and every directory below it are discovered packages
  although none of them holds an `__init__.py`. `include-package-data` is true by default
  since `setuptools` 61. The file finder of `setuptools-scm` reports every file that git
  tracks. Each tracked file below a discovered package therefore shipped.
  `ja4plus-0.6.0.dist-info/top_level.txt`
  named `assets`, `docs` and `ja4plus`, which is the reading that proves the discovery.
  **The repair adds two entries to the one list that already excludes `tests/` and
  `examples/`**, and it adds no second mechanism beside it. The `exclude` key of
  `[tool.setuptools.packages.find]` now reads
  `["tests", "tests.*", "examples", "docs", "docs.*", "assets", "assets.*"]`. A pattern
  matches one package and no subpackage, so the entry `docs.*` carries `docs.specs` and
  `docs.specs.features`. The repository holds no `MANIFEST.in`. **The project manager
  widened this round to `assets/`, which is the same defect on another tree.** `assets/`
  holds one tracked file, `assets/logo.png` at 2423363 bytes. It holds no `__init__.py`, so
  cause 1 above discovered it, and cause 2 shipped it. `README.md` is its one reader, and a
  logo is no run-time dependency of a fingerprinting library. **`assets` carries the
  wildcard entry although it holds no subdirectory today**, because the requirement is that
  no file of the tree ever ships. `examples` keeps the bare name it already had, and
  `test_the_wheel_carries_no_file_outside_the_package_and_its_metadata` covers it.
  **The wheel falls from 96 entries to 39, and it carries the `ja4plus` package and the
  metadata directory alone.** The reading after the `docs/` repair was 40 entries, so the
  three counts are 96, 40 and 39. The file falls from 3139637 bytes to 2551426 and then to
  152780, which is 5% of the first reading. `top_level.txt` fell from `assets`, `docs` and
  `ja4plus` to `ja4plus` alone. The wheel still carries `ja4plus/data/ja4plus-mapping.csv`
  and `ja4plus/py.typed`. **The source distribution does not change, and that is the
  intended state.** It holds 417 members before the repair and 417 after. 64 of those
  members lie under `docs/`, and `assets/logo.png` is among the rest. The file finder adds
  every tracked file whatever the package list holds. `tests/` and `examples/` prove the
  same split: the list excludes both from the wheel and both ship in the source
  distribution. `FR-release-11b` and `FR-release-11c` name both trees, and `FR-release-11d`
  states the top-level name, because `FR-release-11` named the test suite, the examples and
  the vectors and named neither tree. The `Terms` table gains `documentation tree` and
  `assets tree`. **The tests came first.**
  `test_the_wheel_carries_no_file_under_the_documentation_tree` failed on the unrepaired
  tree with `AssertionError: the wheel carries 56 of its 96 entries under docs/, and it must
  carry none`. The three cases of the widened scope failed with
  `the wheel carries 1 of its 40 entries under assets/`, with
  `the wheel declares the top-level names ['assets', 'ja4plus'], and it must declare
  ['ja4plus']`, and with
  `the wheel carries 1 of its 40 entries outside ja4plus/ and the metadata directory`.
  **Each new case reads the artifact and never the working tree**, because the defect lives
  in what the build includes. **An assertion over an empty entry list passes**, so each
  wheel case holds `ja4plus/__init__.py` against the entry list before it reads the rest.
  `test_the_wheel_carries_the_mapping_file`,
  `test_the_source_distribution_carries_the_documentation_tree` and
  `test_the_source_distribution_carries_the_assets_tree` hold the states a wrong exclusion
  rule would produce. **Two cases hold the whole wheel rather than one named tree, and they
  fail on two different faults.** `test_the_wheel_declares_one_top_level_name` reads the
  declaration of `top_level.txt`, and
  `test_the_wheel_carries_no_file_outside_the_package_and_its_metadata` reads the payload. A
  file that ships outside `ja4plus/` under no discovered package reaches no `top_level.txt`,
  so the payload case catches what the declaration case cannot. **A legitimate new top-level
  package moves both cases, and that cost is intended**, because a new importable name
  changes what a user of the release can import. **A mutation proves the three new cases
  discriminate, and it isolates them.** The removal of the two `assets` entries from the
  exclusion list fails exactly those three and passes the other 20. The mutation was written
  to disk, measured, and restored, and the file compared equal by digest after the restore.
  `EXPECTED_CASE_COUNT` of `tests/test_installed_wheel_selection.py` moves from 16 to 23,
  and the `installed-wheel` job stays the only runner of the marker. **#462 filed the
  `assets` finding before the project manager widened this round, so #462 closes as absorbed
  and this round holds the repair.** No file under `ja4plus/` changes and no fingerprint
  moves.

- **The documentation behaviour rule names a command that runs, and a case holds every named
  command to a collection** (#393). Round 163. The Behaviour rules of
  `docs/specs/features/08-documentation.md` read **A code sample is tested by
  `pytest --doctest-glob`**, and the Acceptance criteria named
  `pytest --doctest-glob="*.md" README.md docs/`. **That command collects nothing.** It
  writes `no tests ran` and it exits with the status 5. `--doctest-glob` collects an
  interactive session, written as `>>>` lines above the expected output. Every code sample of
  this project is a fenced code block. The two forms share nothing, so the rule named no
  check at all, and a reader of the page believed the rule covered the samples.
  **The requirements themselves hold.** `tests/test_documentation_samples.py` runs 45
  samples for FR-documentation-4 and FR-documentation-5, and `tests/test_examples.py` runs
  the five scripts of `examples/` under nine cases for FR-documentation-6. #63 built that
  harness, met the requirements, and stopped at the rule rather than editing the
  specification inside a feature diff. **The project manager ruled that the criterion is
  amended and the samples stay fenced.** A rewrite of 44 fenced samples into doctest sessions
  would make several unrunnable, and it would buy no coverage the harness already provides. A
  token doctest added to make the command green would prove nothing. **The defect lived in a
  second file.** The Documentation row of the Testing strategy table of `docs/specs/spec.md`
  named the same command, so one rule stood in two records and this round repairs both.
  `CLAUDE.md` carries no doctest command, and its `## Commands` section holds none.
  **Three sentences of the feature page change and one row of the specification changes.**
  The Behaviour rules now name `pytest tests/test_documentation_samples.py` and
  `pytest tests/test_examples.py`. They state that `--doctest-glob` reads an interactive
  session and collects nothing here. They record that the samples stay fenced, because a
  fenced block is what a reader copies. The Edge cases row reads `The harness case fails`
  where it read `The doctest run fails`.
  **New file `tests/test_documentation_behaviour_rule.py` holds 20 cases in four groups.**
  The command cases run every backticked `pytest` command of the Behaviour rules under
  `--collect-only`, and each one must collect at least one case. The floor case requires two
  such commands. **An aggregate over an empty set passes**, so a deleted rule would satisfy
  the command cases in silence. The discrimination cases prove the measurement fails where it
  must. The doctest command collects 0 cases and exits 5, and the counter reads 0 for a file
  that holds no case. The reader cases prove that `stated_command` raises on an absent
  sentence, on a repeated sentence, and on the text the rules held before this round.
  **The reader parses the case count and never greps it.** A page that held the words
  `0 tests collected` would match a substring search, so the reader matches the summary line
  and reads the exit status beside it. **The recorded reason takes two clauses, and a case
  reads each one.** A reader of the first clause alone would accept a sentence that reverses
  the claim, because the words `collects an interactive session` refuse nothing.
  **Six cases failed on the unamended records, and seven mutations prove the new cases
  discriminate.** This round wrote each mutation to disk, measured it, and restored it, and
  the file compared equal after every restore. A mutation that deletes the sample rule fails
  two cases, and the floor is one of them. A mutation that names the doctest command in the
  rule sentence fails two. A mutation that names `tests/test_no_such_harness.py` fails the
  same two. A mutation that deletes the recorded reason fails one. A mutation that keeps the first
  clause of the reason and drops the consequence fails the consequence case alone. A mutation that reverts
  the row of `docs/specs/spec.md` fails one alone. A mutation that renames the
  `## Behaviour rules` heading fails five. **One premise of the issue was stale and this
  round re-measured it.** The issue reported 45 samples, which is right, and 14 samples
  carrying a marker, which is not. `disposition` reads 15 explicit `skip` markers today, and
  17 markers with the two `raises` markers of `docs/api_reference.md`. This round names no
  page as the fifteenth, because the marker set moved across several rounds of this epic.
  The four-word reason case reaches all 95 skipped blocks and not the marked ones alone.
  **The sweep read every command of `docs/specs/features/*.md`, and three findings reach no
  repair here.** Two acceptance criteria state counts the repository no longer holds.
  `00-foundation.md:214` expects 75 files under `tests/foxio_vectors/` where `git ls-files`
  reports 90. `09-release.md:144` expects the string `0.6.0` in one file where `grep -rn`
  reports eight. `09-release.md:156` requires the wheel to carry no file under `docs/`, and
  `python -m build` on this base produces a wheel of 96 entries that holds 56 of them. That
  third one is a defect rather than a stale count, and #69 already owns it, so this round
  files no duplicate and reports the measurement. **No file under `ja4plus/` changes, no
  fingerprint moves, and the register holds 134 keys against 134 xfailed.**

- **The precedence exception states the register key count the register holds, and a case
  holds it there** (#380). Round 160. `.claude/rules/external-apis.md` read **The exception
  reaches 6 rows of the 135 the register holds**, and the register holds 134 keys. #272
  removed `ssh2.pcapng/JA4L-S` on 2026-08-09, because the repair to
  `ja4plus/fingerprinters/ja4l.py` made the comparison pass, and the prose kept the earlier
  count. **The reach of 6 was correct, and the key count alone was stale.** The two new
  cases prove that split. The reach case passed on the unrepaired prose. The key-count case
  failed with `assert 135 == 134`. **A count that no case measures goes stale.** #345
  repaired this shape in `tests/foxio_deviations.py`, and this round repairs the second
  sentence of the pair. `stated_exception_reach_counts` in
  `tests/test_precedence_exception.py` reads both numbers out of the sentence, and
  `measured_exception_reach_counts` reads the same two counts out of the register.
  `TestTheExceptionReachCounts` holds the two against each other, and it follows the
  `TestTheMarkerRuleCounts` shape of #345. **The reader raises `ValueError` on a document that
  states the counts on no sentence, and on one that states them twice.** A rewording that
  removes the sentence therefore fails the gate. **A check that a rewording defeats is not
  a check**, and two further cases prove the reader in both of those directions. **Both
  counts were proved live**, with `PYTHONDONTWRITEBYTECODE=1` and a cleared `__pycache__`. A
  stale key count fails with `assert 135 == 134`. A stale reach fails with `assert 5 == 6`.
  A removed sentence fails with `ValueError: the rule states the reach counts on 0
  sentences, and it states them on one`.
  **The sweep read every count of register entries in `docs/`, `.claude/` and the root
  documents, and it changed one sentence.** Four other live claims state 134, and each one
  agrees with the register.
  - `docs/specs/spec.md:539`.
  - `docs/specs/features/11-pre-release-validation.md:172`, in
    `FR-pre-release-validation-33`.
  - `docs/specs/features/11-pre-release-validation.md:370`.
  - The marker rule of `tests/foxio_deviations.py:63`, which #345 already holds under a
    case.

  `.claude/rules/external-apis.md` states 43 capability entries and 37 decided value-form
  keys of #129, and the register measures both. **A dated record of a past
  measurement is quoted, not rewritten.** `tests/test_foxio_deviations.py:660` records what
  #341 measured. The module docstring of `tests/test_precedence_exception.py` records the
  135 keys the run of #334 read at the pinned commit. `docs/implementation_notes.md` and
  every page under `docs/specs/foxio/` record the readings of earlier issues. Every
  Changelog row that states a past count records that round. **A correction inside a record
  falsifies the record**, so all of them stay as they read. No file under `ja4plus/`
  changes, no fingerprint moves, and the register holds 134 keys against 134 xfailed.
- **Two timing cases read the work performed rather than the seconds elapsed** (#430).
  Round 158. Both cases compared wall-clock durations. Each one reported the load of the
  host beside the state of the package. #412 met both of them failing beside a mutation
  sweep.
  `tests/test_tcp_stream.py::TestTCPStreamReassembler::test_the_cost_of_a_segment_does_not_grow_with_the_segment_count`
  compared `elapsed(20000)` against `elapsed(5000) * 8`. **That case also passed the
  defect it exists to catch.** `DEFAULT_MAX_STREAM_SEGMENTS` stores 4096 segments and
  refuses the rest. Both readings therefore stopped at the same 4096 stored segments. A
  duplicate check that scans the stored segments read a ratio of 5.975 against the
  threshold of 8. The case now holds no clock. It raises the segment cap to the count it
  feeds. It counts the reads of the stored segments through a `CountingSegmentList`. The
  set of seen segments reads 0.0 segments for each segment at 5000 and at 20000. The scan
  reads 2499.5 and 9999.5. The bound is 4.
  `tests/test_throughput.py::TestTheWorkControl` keeps its clock, because the rise of the
  elapsed time is the property the control exists to prove. It now feeds 1000 packets and
  then 2000, three runs of each count. It compares the fastest run of one count against
  the fastest run of the other. A loaded host adds seconds to a run and removes none, so
  the fastest run of a count is the run the load moved least. The control states no
  tolerance. A runner that writes a constant elapsed time still fails it with
  `assert 1.0 > 1.0`. **A floor on the ratio of the two readings is declined.** The two
  fastest runs read a ratio of 1.219 under a load average of 20 on a ten-core laptop,
  against 1.96 on a quiet host, so a floor of 1.5 fails there. **A deliberate load
  reproduced the failure of #412.** One reading pair of the nine inverted, at 0.8261
  seconds for 1000 packets against 0.7926 for 2000, and the fastest runs kept the order.
  The 20000-packet run of the earlier form leaves the unit suite. No file under
  `ja4plus/` changes and no fingerprint moves.
- **The periodic statistics case states the schedule rather than samples it** (#371).
  Round 157.
  `tests/test_watch_statistics.py::TheStatisticsGoToStandardError::test_the_periodic_line_reaches_standard_error`
  ran `ja4plus watch` with `--stats-interval 0.05`, slept 0.3 seconds inside the capture,
  and asserted that at least 2 statistics lines reached standard error. That count measures
  how promptly the host schedules a thread, which is the fault #369 repaired inside
  `TheReporterWritesOneLinePerInterval`. **#369 could not reach this case with the seam it
  added**, because the case builds no reporter and reaches the reporter through
  `cmd_watch`. `report_statistics` now carries the same `wait` parameter and forwards it to
  `StatisticsReporter`. `ja4plus/cli.py` passes nothing, so the default still waits on the
  stop event and the shipped behaviour is unchanged. The case drives the command through
  `ScriptedReport`, which records the interval and the stream `cmd_watch` passed and carries
  a scripted wait to the reporter. It asserts an exact count of four statistics lines, three
  periodic and one exit summary, where the earlier form asserted a lower bound. It also
  asserts that the interval reaches the wait unchanged, and that the stream is standard
  error. The case therefore proves more of FR-live-capture-9 and FR-live-capture-10 than the
  earlier form proved, and it holds no sleep. **The repair keeps the one argument that
  carries a unique mutation kill.** The sweep of #414 recorded the mutation `0` to `1` at
  `ja4plus/cli.py:871` as killed, at a killed count of 1, and it named this case as the
  sample. That guard reads `seconds <= 0`, and `--stats-interval 0.05` is the one interval
  below one that any case of the suite passes. The repair therefore holds that argument.
- **Four more cases read ambient host state under no guard** (#426). Round 159. The sweep
  of #424 read all 154 files under `tests/` and found four cases of the shape it repaired.
  This round guards all four, and it deletes none of them. **Each case states a real
  requirement, so a guard skips where the host cannot answer and the reason names the
  state.** `the_filter_failure` of `tests/test_watch_capture.py` calls `compile_filter`,
  and `scapy` 2.7.0 raises `ImportError("libpcap is not available. Cannot compile filter !")`
  at `scapy/arch/common.py:87` where the loader cannot open `libpcap`. The call caught
  `Scapy_Exception` alone, so a host without `libpcap` ended four cases with an error
  rather than with a failure. A minimal Linux container is such a host. The helper now
  returns `None` there, and `the_filter_failure_or_skip` skips the four cases that read it.
  `the_absent_interface_failure` raised `AssertionError` where the host holds an interface
  named `nosuchif0`, and it now returns `None` and skips the four cases that read it.
  `test_the_interface_list_of_this_host_holds_a_name` required this host to hold one
  interface, and it now skips where the capture layer reports none.
  `test_three_hundred_calls_hold_the_open_descriptor_count` of `tests/test_watch_stop.py`
  read `os.listdir("/dev/fd")` under no platform guard, and Windows holds no such
  directory; `the_open_descriptor_count` now returns `None` there and the case skips.
  **A guard proved in one direction can skip on every host, and a case that always skips
  measures nothing.** Three new classes therefore run the guarded cases themselves and read
  both directions: `TheFilterCasesGuardOnTheAmbientLibpcap`,
  `TheAbsentInterfaceCasesGuardOnTheNameTheHostHolds` and
  `TheInterfaceListCaseGuardsOnTheListTheHostReports`, beside
  `TheDescriptorCountCaseGuardsOnTheDirectoryItReads` of `tests/test_watch_stop.py`.
  **The `libpcap` direction reaches the real `scapy` translation and no stand-in.** A
  finder on `sys.meta_path` raises `OSError` from the import of `scapy.libs.winpcapy`,
  which is the failure the loader reports, and `scapy` raises the `ImportError` itself.
  **Every run-direction prover reads the ambient state by a route that passes the guard
  it proves.** The first form read the state through the guard. A mutation that made the
  guard skip always then made the prover skip as well, so it measured nothing. The mutation
  now turns four subtests red. **The count case carried a second defect and this
  round repairs it too.** The reading covers every descriptor of the process, so another
  part of the run that opens one moved it, and the case compared for equality.
  `DESCRIPTOR_TOLERANCE` is 16 against the 600 descriptors the leak opens over 300 calls.
  `test_the_case_fails_where_the_monitor_leaks_a_descriptor_for_each_call` opens one
  descriptor inside each capture call and requires the count case to fail. **The tolerance
  states one limit.** A leak below it passes where the equality failed, and the case states
  that trade. No file under `ja4plus/` changes and no fingerprint moves.

- **The capture privilege case read a host that grants the privilege** (#424). Round 152.
  `tests/test_watch_capture.py::TheCommandNamesTheCapturePrivilege::test_the_message_reads_the_failure_this_host_reports`
  asks the real capture layer of the host for the failure it reports without the
  privilege. It guarded on `sys.platform` and on `os.geteuid()`, and it did not guard on
  the state it depends on: whether this host grants the capture privilege to this
  account. **The user ran `sudo chown $(whoami) /dev/bpf*` on 2026-08-09 for #423**, and
  the case then read `AssertionError: the host granted the capture privilege` at
  `tests/test_watch_capture.py:132` on the unchanged base. **A red gate that is normal is
  worse than no gate**, because the next real failure hides inside it. `the_privilege_failure`
  now returns `None` where the host grants the privilege, and the case calls `skipTest`
  with a reason that names the grant. **The case is not weakened and it is not deleted.**
  It stays the only case that reads the failure from the real capture layer, and it still
  runs and still asserts the message on a host that denies the privilege. New class
  `TheCapturePrivilegeCaseGuardsOnTheHostState` proves the guard in both directions,
  because a guard proved in one direction can skip on every host, and a case that always
  skips measures nothing. That class runs the guarded case itself against a patched
  `scapy.arch.bpf.core.get_dev_bpf`: the denial direction reports one case run, no
  failure and no skip, and the grant direction reports one skip whose reason names the
  grant. A third case proves that the probe closes the descriptor `get_dev_bpf` returns,
  which the earlier form leaked on every granting host. No file under `ja4plus/` changes,
  the privilege message does not move, and no fingerprint moves.
- **The network rule of Epic 11 bound every case, and every install case had to violate
  it** (#419). Round 150. `FR-pre-release-validation-26` read `No case of this feature set
  opens a network connection.` `pip install <the wheel>` resolves the shipped dependency
  list, so an install into a clean environment reaches a package index by construction.
  **A measurement of 2026-08-09 states it rather than infers it.** A clean environment that
  installed `ja4plus-0.6.0-py3-none-any.whl` read
  `Downloading scapy-2.7.0-py3-none-any.whl (2.6 MB)` and
  `Downloading cryptography-50.0.0-cp311-abi3-macosx_11_0_arm64.whl (4.0 MB)`.
  **The rule came from #414, where it is correct and narrow**, so this entry keeps it and
  names its scope. `FR-pre-release-validation-26` binds a case of `tests/test_db_offline.py`
  that asserts that `ja4plus/ja4db.py` sends no request, and it names the recorded
  transport `RecordingRequests`. `FR-pre-release-validation-26a` bars the address
  `https://ja4db.com`. `FR-pre-release-validation-26b` permits the package index for the
  install cases of `tests/test_installed_wheel.py`, and `FR-pre-release-validation-26c`
  names `scapy` and `cryptography` as the two dependencies that index resolves.
  **The rule is now a condition a case tests, and not prose alone.** New file
  `tests/test_requirement_scope.py` reads the requirement text of every document under
  `docs/specs/features/`. A requirement that scopes itself to a feature set names one path
  under `tests/` inside backticks. **The check reads a necessary condition and not a
  sufficient one**, because no parser reads which cases a sentence means. **The failing
  direction is proven live.** Against the base the case read
  `AssertionError: these requirements bind a feature set and name no case file: ['FR-pre-release-validation-26']`,
  an injected `FR-release-99` of the same shape read the same message, and the revert
  returned all four cases to green. **The self-review found one gap in the pattern and
  closed it.** The first form read `case` alone, so `No cases open a network connection`
  stated the defect again and passed. The pattern now reads `cases?`. **The sweep found one widened rule of the 200 the base
  holds, and no second one.** `FR-pre-release-validation-33` is the only other requirement
  scoped to a feature set, it binds the issues rather than the cases, and it names
  `tests/foxio_deviations.json`. **`FR-pre-release-validation-16` is untouched, because
  #411 owns it.** The `## Terms` table gains `recorded transport` and `package index`. No
  file under `ja4plus/` changes and no fingerprint moves.
- **The migration page cited round 122 for the item access, and it recorded the narrowed
  certificate readers not at all** (#399, #401, #403). Round 143. The page held eleven breaking
  changes and none recorded #319. That round narrowed `compute_ja4x_from_pem` and
  `compute_ja4x_from_der`, so an input that returned `None` in version 0.6.0 can now raise.
  The page also cited one row under `Round 122, #59 and #364`. The Changelog table of
  `docs/specs/spec.md` holds round 122 for #59 and round 123 for #364. **Both defects sit
  in a page this epic created, and #66 found both while it wrote the release notes.** The
  page now holds thirteen rows: the conflated row parts into two, and the certificate
  readers gain one. **The repair is the two cases that make the page answerable to the
  record.** `test_every_citation_of_the_migration_page_names_the_row_that_records_it` reads
  every `Round N, #M` citation of the page against the Changelog table of
  `docs/specs/spec.md`, and it reads no second file. The first citation case of #66
  compared the `Record` cell of the notes against the cell of the page. Both files held one
  error, so the two agreed and the case passed. That is the eighteenth recorded instance of
  a comparison that never runs.
  `test_every_breaking_change_of_the_record_reaches_the_migration_page` reads the direction
  #66 left open. The case that reads the other direction passes on a page that holds fewer
  changes than the record. **#403 is the sentence this repair falsified.** The release
  notes read "One breaking change reaches this record and reaches no row of the migration
  page", and the new row of #319 made that untrue. **No case read the paragraph**, so a
  reader found it and the suite did not.
  `test_the_release_notes_report_the_gap_the_record_shows_and_no_other` connects the prose
  to the measurement. It reads a present-tense gap claim against the set difference of the
  record and the page, and it fails in both directions: on a claim the record does not
  show, and on a gap the notes report not at all. Six mutations prove the three cases
  discriminate, and each was restored. The unit suite rises from 2499 passed to 2502, and
  coverage holds at 94. The conformance suite reports 134 xfailed against 134 register
  keys. This entry
  changes no file under `ja4plus/` and no fingerprint moves.
- **The memory ceiling control reads a block count, and a busy host no longer moves it**
  (#389). Round 144. `TestTheStatedMemoryCeiling::test_a_smaller_entry_count_holds_less_resident_memory`
  failed and then passed on an unchanged tree, and five workers reported it. The case is
  the control that proves the entry count bound holds the ceiling, and **a control that
  fails when nothing is wrong teaches a reader to disregard it.** The case now reads the
  count of memory blocks the run holds, and it carries the name
  `test_a_smaller_entry_count_holds_fewer_memory_blocks`. **Memory pressure is the
  mechanism, and processor contention is not.** A resident reading states what the host
  left in memory. A host under memory pressure reclaims the pages of a running process,
  and it reaches the run that holds the most memory first. The reclaim moves the two runs
  by different amounts, and it moves the growth ratio toward one. **The reproduction ran
  on one Ubuntu 24.10 host with 56 cores.** Each measurement run ran under `systemd-run
  --user --scope -p MemoryMax=<limit>`. The resident ratio read 0.434 at no limit, 0.962
  at 80 MiB and 0.786 at 75 MiB, and at 70 MiB both runs added 0.00 MiB. **The block ratio
  read 0.392 at every one of the four.** A deliberate processor load of 56 processes that
  hold a processor busy held the load average at 58 for three rounds, and it moved neither
  reading. **A rule that repeats the pair and takes the median repairs nothing.** Three
  rounds at the 80 MiB limit read 1.047, 0.885 and 1.045. The rule also costs three times
  the wall clock. The run collects the cyclic garbage before it counts the blocks. That
  collection moves the macOS ratio from 0.612 and 0.664 across two rounds to 0.398 at each
  of three. **`CONTROL_GROWTH_RATIO` stays 0.85**, and the mutation that raises the control
  bound to the shipped 10000 reads 1.361 on Linux and 1.367 on macOS. **The floor moves
  from 10.0 MiB to four blocks for each packet**, because a MiB floor is the reading the
  host moves. Under the 70 MiB limit the shipped run added 0.00 MiB and 376954 blocks. The
  measured rate is 12.37 blocks for each packet at the default size, so the reading sits
  3.1 times above the new floor. The retired MiB floor sat 2.9 times below its reading, so
  the new floor holds the strength the old one held. **No file under `ja4plus/` changes and
  no fingerprint moves.**

- **`generate_ja4` reads a TLS info dictionary, and the documentation stated a packet**
  (#63). Round 138. `README.md` and `docs/api_reference.md` each wrote
  `generate_ja4(packet)`, and the call raises `AttributeError: get`. The function reads
  the dictionary that `ja4plus.utils.tls_utils.extract_tls_info` returns. Eight of the
  nine other one-shot functions read a packet. `generate_ja4x` reads a dictionary that
  `docs/api_reference.md` already recorded. **The sample harness of #63 found this on its
  first green run, and no case reached it before**, because nothing ran the sample. This
  entry repairs the two documents and changes no signature.

- **Six documents stated a count of ten methods, and the count is eleven** (#387). Round
  162. `JA4LFingerprinter` writes `JA4L-S=` at `ja4plus/fingerprinters/ja4l.py:446` and
  `JA4L-C=` at `:482`, so ten fingerprinter classes carry eleven methods. **The measurement
  reproduces on the base commit `d123ab9` and it carries no number from the issue body.**
  `__all__` names ten `generate_` functions, the module of `generate_ja4l` writes both value
  prefixes, and `FOXIO_METHODS` holds twelve names, so eleven of twelve reach a generator
  and JA4TScan reaches none. **The issue named three documents and a sweep of the whole
  corpus found six.** `docs/specs/features/08-documentation.md` and `docs/specs/spec.html`
  held the implemented count of ten, and `docs/api_reference.md`, `docs/usage.md`,
  `docs/specs/features/03-concurrency-safety.md` and the `Data model` table of
  `docs/specs/spec.md` called the ten fingerprinters ten methods. **The prose now counts
  fingerprinters and values where it counted methods**, matching the
  `FingerprintResult.type` docstring that round 139 wrote. **The reason stands beside the
  number in every document that states it**, because a bare eleven invites the next reader
  to count the classes and correct it back. New file
  `tests/test_documented_method_count.py` holds 151 cases. It reads the method set out of
  `__all__` and out of the return lines of each generator's module. A case that restated
  eleven would pass on a document that contradicts the package. **The cases came first and
  they bite**: 10 failed against the unchanged documents and 128 passed. **Seven mutations
  prove they discriminate.** The first replaces `JA4L-S=` with `JA4L-X=` on the return lines
  of `ja4plus/fingerprinters/ja4l.py` and leaves the docstring that states the same format.
  It drops the count to ten and fails all five documents that state eleven. The second
  removes `generate_ja4d6` from `__all__`. The other five restate ten in one document, drop
  the reason from one document, and apply the class count to the word `method` on two pages.
  Each was restored, and `inspect.getsource` confirmed the live source in both directions.
  **The self-review found two defects in the reader and each is now closed.** The first read
  the whole module source for a value prefix, so the docstring of
  `ja4plus/fingerprinters/ja4l.py:6` satisfied the check on its own. A change that deleted
  every emitter would have kept the count at eleven, and the reader now reads the return
  lines alone. The second searched the joined page for a quoted passage. It paired a
  quotation mark of one line of `docs/usage.md` with a mark 40 lines below it, and it
  dropped every word between them, so the reader matched nothing on that page. It now drops
  a quotation one line at a time. **The review also proposed five rewordings that the first
  reader read nothing in**, among them "supports ten of FoxIO's methods" and "ten of twelve
  implemented". The reader now holds a set of claim verbs rather than the one verb
  `implement`, and it allows two words between the count and the noun.
  **Five findings reach no repair here.** #449 records that `docs/specs/spec.html` states
  "Seven of twelve FoxIO methods are specified only as images" where the same page states
  eleven, and that `SUPERSEDED_COUNT` of `tests/test_documentation_image_count.py` reads over
  it because the page writes no `the`. #450 records the ten files under `tests/` that call
  the ten fingerprinters ten methods, and it names the decision that `ProcessorStats.method`
  needs. **Four docstrings of `ja4plus/watch.py` carry the same counting error**, at lines
  13, 81, 115 and 518, and the criteria of #387 forbid a change under `ja4plus/`, so #450
  records them too. #453 records a separate stale number the sweep met:
  `docs/specs/features/03-concurrency-safety.md` states sixteen state tables where
  `docs/api_reference.md` states seventeen, and a live `Processor().stats()` reports
  seventeen. The body of #62 still states ten of the twelve, and it is a tracker record
  rather than a document of this repository. **No file under `ja4plus/` changes and no
  fingerprint moves.**

- **One reader reads the entries of a dependency block, and it reads no quoted substring**
  (#452). Round 185. `_dependency_block` of `tests/test_documentation_site.py` collected
  every double-quoted substring of a dependency block, so a comment inside the block read
  as an entry. **A reader that is correct only because of what its callers happen to read
  is the defect**, and #378 found it while it stopped importing the helper rather than
  change it. **The premise was re-measured against the current tree and it holds.** The
  unrepaired reader returns `['pytest==8.4.2', 'pytest-cov==7.1.0', 'ruff==0.16.2',
  'mypy>=1.11', 'not spec_validation', 'build==1.4.4']` for the `dev` extra, and
  `not spec_validation` is a fragment of the command inside the comment beside
  `build==1.4.4`. New file `tests/dependency_entries.py` holds `dependency_lines` and
  `dependency_entries`, and every caller now reads it. `_dependency_block` and the
  `_dev_lines` and `_dev_entries` of `tests/test_lint_gate_pin.py` parse nothing of their
  own. **#446 widened the hazard and answered it with a second reader inside that file**,
  because every entry of the extra now carries a comment above it, and two readers of one
  block can disagree. **The module reads lines and no TOML.** `tomllib` reaches the
  standard library at Python 3.11, `pyproject.toml` states `requires-python = ">=3.9"`, and
  `FR-foundation-13` runs the matrix from Python 3.9, so an import of `tomllib` would fail
  two jobs. The `dev` extra names no `tomli`. **A comment starts at a `#` that stands
  outside a string**, so one scan drops a comment line and a comment after an entry, and an
  entry that carries a fragment marker in a URL survives. **The tests came first**, and the
  unrepaired tree failed
  `tests/test_documentation_site.py::test_the_reader_returns_the_entries_of_the_dev_extra_and_no_comment_fragment`
  with `AssertionError: At index 4 diff: 'not spec_validation' != 'build==1.4.4'`. **Each
  case names the entries it expects**, because a repair that returns an empty list passes a
  case that reads the absence of the fragment alone. Three cases hold the `dev` extra, the
  runtime block and the `docs` extra by name, and new file
  `tests/test_dependency_entries.py` holds eleven cases against the shapes no block of
  `pyproject.toml` carries today. **The reader refuses a block that holds no entry**,
  because an aggregate over an empty set passes and a caller would read a clean block.
  **The self-review found one hole and the reader now closes it.** TOML holds a literal
  string in single quotes, the first form of the reader read the double-quoted form alone,
  and an entry of the other form would have disappeared with no offender reported. The
  reader now holds both forms, and it holds the quote that opened a string, so the
  apostrophe of an environment marker closes no basic string. **The reader reads no escape
  sequence, and a line that holds one raises.** A silent half of an entry is the worse
  result, so `"foo\"bar"` fails rather than returns `foo\`. **Five mutations prove the
  cases discriminate.** A reader that keeps every comment fails 4 cases, among them the
  `dev` extra case and `test_the_decision_covers_every_entry_of_the_dev_extra`. A reader
  that cuts a line at the first `#` fails the fragment-marker case alone. A reader without
  the floor fails the empty-block case alone. A reader of the double-quoted form alone
  fails the literal-string case alone. A reader without the open-string guard fails the
  escape case alone. Each mutation restored from a snapshot of the implemented tree, and
  the restored form passes 58 of 58 every time. The `Terms` table of `docs/specs/spec.md`
  gains `dependency block`, because that table already rejects `dependency list` as a
  synonym of `dependency record`. **No file under `ja4plus/` changes and no fingerprint
  moves.**

### Changed

- **Python 3.9 leaves the supported set** (#575). Round
  212. **The user rules on 2026-08-10 that Python 3.9 leaves the set**, because it reached
  its end of life in October 2025. **Five dependabot pull requests each read
  `requires_python: >=3.10` against a matrix that ran Python 3.9**, so each one turned five
  jobs red and dependabot raised it again after every close. **Four records state the
  interpreter set, and a change that reaches three of them leaves a reader with a wrong
  page.** `requires-python` of `pyproject.toml` reads `>=3.10`, the
  `Programming Language :: Python :: 3.9` classifier leaves that file, the matrix of
  `.github/workflows/test.yml` runs 3.10 through 3.13, and `FR-foundation-12`,
  `FR-foundation-13`, `README.md`, `docs/specs/spec.md`, `docs/specs/spec.html` and
  `docs/migration-0.6-to-1.0.md` each state the new floor. **`target-version` of
  `[tool.ruff]` reads `py310`, which is a fifth statement of the same floor**, and `ruff`
  reads it to decide which syntax a lint rule accepts. **New file
  `tests/test_interpreter_set.py` holds those records against each other**, so a later
  interpreter change moves all of them or fails a case. **The case came first and it failed
  on a mutation of one record**:
  ``AssertionError: the records of the interpreter set part: ['pyproject.toml requires >=3.10 and the matrix runs 3.9 through 3.13']``,
  measured with `requires-python` moved alone and the file restored. **A reader that finds
  no interpreter reports agreement over an empty set**, so
  `test_every_reader_finds_an_interpreter` states the floor of every reader and five cases
  drive `disagreements` over text the file holds. **The matrix falls from six jobs to
  five**, so `MATRIX_JOB_COUNT` of `tests/skip_gate.py` reads 5 and the skip gate downloads
  nine reports rather than ten. **`test (ubuntu-latest, 3.9)` is a required status check of
  `dev`, and no job produces it after this round.** A required check that never reports
  refuses every merge, so `.claude/rules/batch-gate.md` states eleven required contexts and
  `tests/test_batch_gate_protection_rule.py` holds the same eleven. **The user removes the
  context at the provider, and no agent removes it.** A read of 2026-08-10 reports that the
  user already made that change: `gh api repos/Crank-Git/ja4plus/branches/dev/protection`
  returns the eleven names the rule file lists, so the two live cases of that file pass
  rather than fail. **Two cases of `tests/test_breaking_change_record.py` read the record
  for the floor, and each one demanded a numbered round.** A member writes `TBD` until the
  batch gate, so a floor move could satisfy neither case on the branch that makes it. Each
  reader now accepts the unassigned record beside a numbered one, and
  `test_the_floor_reader_reads_no_entry_that_records_no_round_at_all` states that an entry
  with no round sentence still fails. The module cases keep the numbered reader. **The five
  pins that Python 3.10 unblocks stay where they are**, because #576 takes them, and each
  pin comment now names that issue rather than a matrix row that no longer runs. **No file
  under `ja4plus/` changes and no fingerprint moves.** The conformance suite reports 1635
  passed, 143 skipped and 140 xfailed before this round and the same three counts after it.
  **This change is breaking, and #578 carries it into version 1.1.0.** The two
  breaking-change tables of this record hold version 0.6.0 against version 1.0.0, so the
  release section of version 1.1.0 records this move and those tables do not.
- **The three action bumps land, and the prose beside each pin moves with it** (#577). Round
  215. Dependabot opened #556, #554 and #552, and each one crosses a major version.
  `actions/upload-pages-artifact` moves from 3.0.1 to 5.0.0, `actions/deploy-pages` moves
  from 4.0.5 to 5.0.0, and `actions/download-artifact` moves from 7.0.0 to 8.0.1. **Every
  pin comes from the provider, and none of the three comes from the number dependabot
  wrote.** `gh api repos/<owner>/<repository>/git/ref/tags/<tag>` answered `"type":"commit"`
  on all three, so each tag points at a commit and no reader has to dereference a tag
  object. The three commits are `fc324d3547104276b827a68afc52ff2a11cc49c9`,
  `cd2ce8fcbc39b97be8ca5fce6e763baed58fa128` and
  `3e5f45b2cfb9172054b4087a40e8e0b5a5461e7c`.
  **`actions/download-artifact` is the one bump with a live dependent**, because round 201
  built the `skip-gate` job on it. The release note of 8.0.0 names three changes, and this
  round read each one against that job. The action reads the `Content-Type` header and it
  unzips no file that is not a zip, and the new `skip-decompress` input turns the
  extraction off. `digest-mismatch` defaults to `error`, where version 7 logged a warning
  and carried on. The package moves to ESM. **No change of the three touches the pattern
  behaviour, the merge behaviour or the directory layout.** A read of `action.yml` at
  `v7.0.0` and at the new commit proves it: `pattern`, `merge-multiple` and `path` each
  carry the same description and the same default in both files, `merge-multiple` still
  defaults to `false`, and `download-path` is still the one output. Version 8 adds two
  inputs and this job names neither one. **The default of `error` is the one behaviour
  change that reaches the job**, and a report whose digest the provider disowns now fails
  the run rather than reaches the gate.
  **`actions/upload-pages-artifact` crosses two major versions**, because this project ran
  3.0.1 and no 4.x release at all. Version 4.0.0 drops a hidden file from the archive, and
  version 5.0.0 adds the `include-hidden-files` input that keeps one. The `tar` line of the
  composite action carries `--exclude=.[^/]*` where that input reads false. **The input
  stays at its default, because the built site holds no hidden file.**
  `mkdocs build --strict` produced 81 files on 2026-08-10, and `find <site> -name ".*"`
  counted 0. Version 5.0.0 also moves the inner `actions/upload-artifact` from a floating
  `@v4` to a pinned 7.0.0, so a second reference of this project stops following a tag.
  **`actions/deploy-pages` moves no input and no output.** `token`, `timeout`,
  `error_count`, `reporting_interval`, `artifact_name` and `preview` each keep the name and
  the default that 4.0.5 gave them, `page_url` stays the one output, and the runtime moves
  from `node20` to `node24`. **The runner already runs a `node24` action of this
  repository**, because `actions/download-artifact` 7.0.0 declared that runtime and the
  `skip-gate` job has run green on it since round 201.
  **New file `tests/test_workflow_action_pins.py` holds the pins and the prose against each
  other**, and the case came first. `tests/test_documentation_publish.py` already held the
  commit rule over one workflow, and this file holds it over all five. **The first form of
  the citation reader read one file at a time, and its own floor refused it**:
  `AssertionError: the reader collected 3 citations, and the floor is 5`.
  `.github/workflows/docs.yml` names `upload-pages-artifact` and pins it nowhere, and
  `.github/workflows/docs-build.yml` names the deployment action and pins it nowhere, so
  the two stale sentences this round exists to repair were the two the reader missed.
  `repository_majors` reads the pins of every workflow instead, and it leaves out an action
  that two workflows pin at two major versions. **The corrected reader then failed on the
  pins alone**, with five stale comments and this second failure:
  ``AssertionError: these registers name another version: ['docs/specs/features/08-documentation.md names v4 against the pin v5', '.claude/rules/external-apis.md names v4 against the pin v5']``.
  Ten cases hold the reader itself, and four of them read a mutation the case writes rather
  than a file of this repository. **A self-review raised three sentences past the 25-word
  limit of rule 1, and each one is now two sentences.** It also raised one limit of the
  reader, and this round declines the repair. `stale_citations` matches the form `v5` and
  never the form `version 5`, and a wider pattern reads a correct sentence as a finding,
  because a comment of this repository reports the version another project names. The
  module docstring records that limit.
  **The run of the provider is https://github.com/Crank-Git/ja4plus/actions/runs/31447029196,
  and it concluded `success` on all twelve jobs.** The `skip-gate` job proves the download
  bump on the runner, which is the one place these actions run. Its log reports
  `Found 10 artifact(s)` under `Filtering artifacts by pattern '*-results*'`, it extracts
  each one into `skip-reports/<artifact name>`, and it reports a matching SHA-256 digest for
  every one of the ten. The census reads `The skip gate read 10 reports that hold 6620 cases
  between them, and found 152 cases that ran on no job`, and the allowlist covers all 152.
  **No run of the provider covers the two documentation actions, and this record states why
  rather than reads an absence as a pass.** `.github/workflows/docs-build.yml` filters four
  paths and its `pull_request` trigger names `master` and `dev` alone, so a member pull
  request into an integration branch creates no run of it. The upload step also carries
  `if: ${{ inputs.upload_pages_artifact }}`, which reads false on every event other than
  the call that `.github/workflows/docs.yml` makes. That workflow deploys on a push to
  `master`, and a promotion to `master` is the step the user approves. **A read of
  2026-08-10 supersedes the Pages measurement of 2026-08-09 that #66 recorded.**
  `gh api repos/Crank-Git/ja4plus` reports `has_pages: true` where the earlier read
  reported `has_pages: false`, `gh api repos/Crank-Git/ja4plus/pages` reports
  `build_type: workflow` and `status: null`, and the branch policies of the `github-pages`
  environment name `dev` and `master`. **`status: null` records that Pages has published
  nothing yet.** This round starts no deployment, because a run of the publish workflow
  publishes a public website and the user owns that step.
  **No file under `ja4plus/` changes and no fingerprint moves.**

- **The five development pins that Python 3.10 unblocks land** (#576). Round
  214. **#575 dropped Python 3.9, and each of these five releases requires Python 3.10.**
  `pytest` reaches 9.1.1 (#555), `build` reaches 1.5.0 (#557), `twine` reaches 7.0.0
  (#553), `mkdocstrings` reaches 1.0.6 (#559) and `mkdocstrings-python` reaches 2.0.5
  (#558). **This round adopts each version in `pyproject.toml` and it merges no dependabot
  pull request**, because the batch model runs the provider once for the batch and five
  pull requests into `dev` would run it five times. **A pin of this repository is an
  invariant, so this round reads each bump rather than takes it.** **`pytest` 9 is the one
  release that can move the suite, and it moved no case.** A read of 2026-08-10 collected
  4669 unit cases under 8.4.2 and 4670 under 9.1.1, and the one case is the case this round
  wrote. The conformance suite collected 1918 cases under each release. 9.0.0 turns every
  `PytestRemovedIn9Warning` into an error, it reads one prefix of two overlapping path
  arguments, and it enters the continuous-integration mode only where `$CI` or
  `$BUILD_NUMBER` holds a value. **This suite holds none of those three shapes.**
  **The two `mkdocstrings` entries move as one pair**, because each line of the handler
  names its own generator range. #391 measured the incompatible pair: the 1.x handler
  imported `mkdocstrings.handlers.base`, and `mkdocstrings` 1.0.0 removed that public
  module. The 2.x handler imports from `mkdocstrings` directly and it accepts
  `mkdocstrings>=0.30`. **The `griffe` pin stays at 2.1.0**, because that release requires
  `griffelib==2.1.0` and `mkdocstrings-python` 2.0.5 asks for `griffelib>=2.0`.
  `mkdocs build --strict` built the site in 2.13 seconds, it reported no warning, and each
  of the four pages under `reference/` renders its objects. **`twine` and `build` reach the
  release path, which no continuous-integration job runs**, so this round ran
  `python -m tests.release_verification --dist dist` by hand. It built
  `ja4plus-1.0.1-py3-none-any.whl` and `ja4plus-1.0.1.tar.gz`, `twine check` reported
  `PASSED` twice, the console script of the clean environment wrote `ja4plus 1.0.1`, the
  conformance suite ran 1918 cases there, and the command reported
  `release check: PASSED. The release is ready to publish.` **New case
  `test_no_pin_comment_names_an_interpreter_the_supported_set_dropped` of
  `tests/test_lint_gate_pin.py` reads every comment of the extras table against
  `requires-python`.** **The case came first and it failed on the committed comments**,
  which held six lines that name a dropped interpreter, the first of them
  ``'# and the matrix ran Python 3.9 until #575 moved the floor. 8.4.2 is the newest release'``.
  **A comment that states a superseded reason is a defect**, so the prose of each pin moves
  with the pin. `pyproject.toml`, `.github/workflows/docs-build.yml`, `mkdocs.yml`,
  `docs/specs/features/08-documentation.md` and the module docstring of
  `tests/test_lint_gate_pin.py` each state the live reason now. `[tool.mypy]` keeps its
  reference to Python 3.9, because that comment records a past measurement and the case
  reads the extras table alone. **No file under `ja4plus/` changes and no fingerprint
  moves**, and the conformance suite reports 1635 passed, 143 skipped and 140 xfailed.
- **Version 1.0.0 reaches the repository, and the development status moves to
  `5 - Production/Stable`** (#543). Round 207. Three lines change. `ja4plus/__init__.py:101`
  reads `__version__ = "1.0.0"`, the release heading of this file reads
  `## [1.0.0] - 2026-08-10`, and the `classifiers` list of `pyproject.toml` reads
  `Development Status :: 5 - Production/Stable`. **The declaration stays a plain string
  assignment**, because `setuptools` reads the value from the syntax tree and a computed
  value would make a build import the package and every dependency it loads. #67 measured
  that. **The classifier is a promise about the interface, so the commit that makes the
  promise true writes it**, which is the ruling #69 records. **This round publishes nothing.**
  It creates no release, it tags nothing and it starts no workflow. **The cases came first,
  and two of them failed against the version edit alone.** `tests/test_version_gate.py`
  grows from 14 cases to 28.
  `test_the_changelog_dates_the_section_of_the_declared_version` failed with
  ``AssertionError: `CHANGELOG.md` heads the declared version 1.0.0 with 'unreleased', and a
  declared version carries a release date``, and
  `test_the_classifier_states_the_promise_of_the_declared_version` failed with
  ``AssertionError: `pyproject.toml` declares `Development Status :: 3 - Alpha`, and version
  1.0.0 states `Development Status :: 5 - Production/Stable```. **A restored mutation
  reproduces the first one**: the heading set back to `## [1.0.0] - unreleased` fails that
  case and the file was restored. `tests/version_gate.py` gains four readers.
  `release_date_disagreement` holds the heading of the declared version against a date, and
  `classifier_disagreement` holds the classifier against the version. **A version of 1.0.0
  or later states the stable classifier and a version below 1.0.0 states
  `Development Status :: 3 - Alpha`**, so a later 2.0.0 cannot return to the alpha
  classifier without a failure. **Each reader states a floor, because an aggregate over an
  empty set passes.** A version the changelog heads nowhere fails, project metadata that
  declares no `Development Status` classifier fails, and two such classifiers fail.
  **The build reads the version statically, and a clean environment proves it.** A virtual
  environment that held `build` 1.4.4 alone, and neither `scapy` nor `cryptography`, built
  `ja4plus-1.0.0-py3-none-any.whl` and `ja4plus-1.0.0.tar.gz`. The wheel `METADATA` and the
  source-distribution `PKG-INFO` each read `Version: 1.0.0` and
  `Classifier: Development Status :: 5 - Production/Stable`.
  **`python -m tests.release_verification --dist dist` reports
  `release check: PASSED. The release is ready to publish.`**, and no continuous-integration
  job runs that command. Its console script wrote `ja4plus 1.0.0` and its conformance run
  reported 1635 passed, 143 skipped and 140 xfailed against the installed wheel.
  **Three readings of an independent review reach this round, and each one is a claim about
  the version or a number a round of this batch wrote.** `docs/implementation_notes.md`
  headed a section `The Rust snapshot holds 38 JA4T reference values` while
  `test_the_local_snapshots_hold_the_thirty_nine_values_the_reading_counts` asserted 39, and
  a read of 2026-08-10 took every number of that section from the repository again: eleven
  local Rust snapshots, seven of which hold 39 `ja4t` values, 38 values reproduced exactly,
  1 value that differs, 0 streams that emit more than one value, and 46 cases that stop
  running when `("JA4T", "ja4t")` leaves `SNAPSHOT_METHODS`. **The section named two register
  entries that `tests/foxio_deviations.json` no longer holds**, and the register holds one
  JA4T key today, `gre-erspan-vxlan.pcap/0:65174/JA4T.1`, which #215 decided. `CLAUDE.md:7`
  read `Version 0.6.0 is on PyPI. The project is working toward version 1.0.0.`, and the
  bump makes both sentences false. **The corpus of
  `tests/test_documentation_version_claims.py` now reaches `CLAUDE.md`**, which #545 left
  outside it, so the next bump cannot leave that page behind. The corpus floor is 20 pages
  and the corpus holds 29. **A restored mutation proves the reach**: the sentence
  `Version 1.0.0 is not released yet.` in `CLAUDE.md` fails
  `test_no_page_calls_a_checked_version_unreleased`, and the file was restored.
  `.claude/skills/release/SKILL.md` gains the classifier rule and its step 2 runs the two
  new readers. `docs/specs/features/09-release.md` ticks the `FR-release-12` criterion and
  records the commit that wrote the classifier. `mkdocs build --strict` passes. **No file
  under `ja4plus/` changes except the version line, and no fingerprint moves.** The
  conformance suite reports 1635 passed, 143 skipped and 140 xfailed before this round and
  the same three counts after it.
- **The vocabulary keeps `ruling`, and `decision` gives way to it** (#533). Round
  205. The `## Terms` table of `docs/specs/spec.md` held neither word, and the prose rotated
  the two against each other across the whole specification. Rule 7 of
  `.claude/rules/ste.md` bars that: "One concept, one word. Never rotate synonyms for
  variety." **The user ruled on 2026-08-10 that the vocabulary keeps `ruling`**, and #533
  records that ruling. The table now holds one row: `ruling` is one determination the user
  makes where no source settles the question, and the fourth column rejects `decision`,
  `call` and `verdict`. **A ruling is the choice of a person and a reading is a conclusion
  about a source**, so the row states the boundary against `reading` that #533 found
  missing. 135 lines of 29 documents now name the
  term, and `docs/specs/spec.html` carries two corrections because a writer edits that page
  by hand. **New file `tests/test_ruling_vocabulary.py` holds 142 cases**, and 30 of them
  failed before the sweep landed. It reads the tracked Markdown corpus with
  `git ls-files` and it walks no directory, because #473 measured that a walk of the
  checkout reads the pages of every live worker worktree. **Two mutations prove that the
  cases bite, and both are restored.** A page that names the barred word reports
  ``AssertionError: docs/usage.md names 'decision' at ['form, and #215 records the
  decision'], and the `## Terms` row of 'ruling' rejects that word``. A row that drops the
  barred word from its fourth column reports `AssertionError: the row of 'ruling' rejects
  ['call', 'verdict'], and it names no 'decision', so every case here forbids a word the
  vocabulary admits`. **The floor fails a reader that names no page**, and it reports `the
  corpus holds 1 Markdown pages, below the floor of 20, and an aggregate over an empty set
  passes`, because an aggregate over an empty set passes. **The sweep reads the noun and it
  reads no verb.** Rule 6 states one word, one meaning, one part of speech, so `decides` and
  `decided` stay everywhere. The `decided` field of `tests/foxio_deviations.json` is a
  schema key that `tests/foxio_deviations.py` reads, and a schema key is not prose. The rule
  of `CLAUDE.md` that the specification decides intent and schema keeps its verb. **Three
  records keep the barred word, and each decline is stated rather than left to a reader.**
  `CHANGELOG.md` and the `## Changelog` table of `docs/specs/spec.md` each record one past
  round, and #441 already made that reading for `reporter`. Eighteen entries and about
  fifty-five rows hold the word, and this round leaves every one exactly as it reads.
  **`.claude/rules/ste.md` exempts those two records from rule 1 and rule 3 alone, and it
  states that rule 7 reaches both**, so the decline rests on the verbatim list of that file
  and not on the exemption. Where the reading is unclear this project leaves the record
  alone. The third record is the blockquote of `docs/specs/foxio/zeek.md`, which quotes a
  sentence #515 superseded under the line "The sentence below is the state before that,
  quoted rather than rewritten"; the live sentence below it now names the term.
  `readable_prose` cuts all three, and it cuts every fenced block and every code span, so
  the branch name `batch/266-register-gate-and-decisions` stays. **The case reads no Python
  file, which is a hole this round states rather than hides.** #533 bars a change under
  `ja4plus/`, and nine comments and docstrings there hold the noun, so a reader of the
  Python corpus would fail a case #533 forbids the repair of. #548 holds that hole and it
  names the nine. `tests/test_foxio_license_register.py` renamed `NO_DECISION` to
  `NO_RULING` and one case with it, because the divergence register row it reads now states
  `recorded no ruling about JA4Scan`. **A review of the first push found two defects, and
  both are repaired here.** The first is that the reader carried a blind region and the
  sweep therefore had a gap. **A line that opens with three backticks is not always a
  fence.** `docs/specs/foxio/JA4X.md:235` opens with three backticks, wraps the value
  `JA4X=2bab15409345_af684594efb4_000000000000` in them, and closes them again on the same
  line, so it is an inline span. The first reader took it for a fence
  opener, which shifted every pair below it across the 17 markers of that file and built
  three phantom blocks of 34, 128 and 160 lines. **The reader read no prose inside them, so
  nine rotations passed the gate and a review found them instead.** CommonMark states that
  the info string of a fence holds no backtick, so `FENCE_DELIMITER` now requires that no
  backtick follows the marker, and `without_quoted` tracks a fence one line at a time. The
  corrected reader reported all nine at once and the sweep took them. **The gap reached one
  file and no other**, because the fences of every other page paired correctly. The second
  defect is a wrong-sense swap at `docs/specs/spec.html:92`. That sentence read "That card
  gave the decision to the expected-output files", where the word named precedence handed to
  a source rather than a determination a person makes, and an expected-output file issues no
  ruling. It now reads "That card gave precedence to the expected-output files", which names
  the mechanism. **All 135 swapped lines were read again against the Terms row**, and this is
  the one instance that was reverted. **One case was missing, and it is the reason a review
  found the first defect rather than a gate.** The corpus case reads one word at a time, so
  it reports nothing about a pair, and the reference at `docs/specs/foxio/JA4X.md:635` took
  the term while the heading at line 254 kept the barred word.
  `test_no_quoted_cross_reference_disagrees_with_the_heading_it_names` now holds every quoted
  cross-reference against the heading it names, and it pairs a reference that wraps across
  two lines. A heading that reads `#### The rulings of 2026-08-08, and the contradiction it
  records` while the reference keeps the singular reports ``AssertionError:
  docs/specs/foxio/JA4X.md holds a cross-reference that no heading matches: ["'The ruling of
  2026-08-08, and the contradiction it records' names the heading 'The rulings of 2026-08-08,
  and the contradiction it records'"]``, and the corpus case stays green under that mutation,
  which proves the new case reads a class the word-level case cannot. The mutation is
  restored. **A third review found a readability regression at five sites, and it is no
  vocabulary error.** The clause `The ruling reverses the D6 and D7 ruling of #215` carries
  both words in the right sense, and the swap put two different rulings under one word in one
  clause. The second word goes rather than the first, because `#215` already names which
  ruling it is, so each site now reads `The ruling reverses D6 and D7 of #215`. The five are
  `docs/specs/foxio/JA4T.md:73`, `docs/specs/foxio/JA4T.md:216`,
  `docs/specs/foxio/deleted-text-specifications.md:242`, `docs/implementation_notes.md:578`
  and the `Part e of JA4TS` row of the divergence register. Each one was read in place,
  because the five sentences differ around the clause. `docs/specs/foxio/zeek.md:618` carries
  the clause once and this round leaves it, because that line held `ruling` before #533 and
  no swap reached it. **The sub-merge gate found one more instance, and a member wrote it
  after the sweep ran.** #512 landed on the integration branch while this member worked, and
  it wrote `records the decision` into `.claude/skills/release/SKILL.md:36`. Neither member
  is wrong: #512 wrote correct prose against the vocabulary of its day, and this round states
  the vocabulary that now holds. This member took the integration branch, swept that line to
  `records the ruling`, and read the whole file rather than the one line, because #512
  rewrote two steps and added a section. #546 also landed while this member worked and wrote
  prose into `.claude/rules/batch-gate.md`, `.github/workflows/test.yml` and
  `docs/specs/features/09-release.md`; a read of all three reports no instance. The case
  reports 146 passed on the merge result and 136 lines of 30 documents now name the term.
  **A member gate reads the corpus at one moment, and it bars no word a later member
  writes.** This case therefore holds the corpus where it runs, and only a run on the merge
  result holds the corpus a reader gets. #438 and #530 recorded the same shape for two other
  gates. **The batch gate is where this case must run**, and it runs there today, because
  `.github/workflows/test.yml` filters no path and accepts every pull request into `dev`. No
  repair is needed for that, and it is a property of the batch model rather than a defect of
  this case. **This round moves no fingerprint, and no file under `ja4plus/` changes.**
- **The ruling vocabulary case reads the Python prose corpus** (#548). Round
  210. Round 205 built `tests/test_ruling_vocabulary.py` over the Markdown corpus, and its
  module docstring stated the hole rather than hid it: the case read no Python file, because
  #533 barred a change under `ja4plus/`. **A read of the base commit `d0d7c81` found the
  barred noun in nine comments and docstrings under the package**, five in
  `ja4plus/fingerprinters/ja4ssh.py`, three in `ja4plus/utils/http_utils.py` and one in
  `ja4plus/fingerprinters/ja4l.py`. This round extends that reader rather than writes a
  second one. **A case reads a Python file as prose and never as text.** `python_prose` of
  `tests/test_documented_method_count.py` parses the file and returns the comments and the
  docstrings alone, and `without_quoted` then cuts every code span, every fenced block and
  every blockquote line, exactly as it cuts one of a Markdown page. **A string literal that
  is no docstring reaches no case, and the reader leaves it exactly as it reads.** Such a
  literal is data and not prose: a case compares it, an assertion states it, a schema names
  it, or a fixture holds the sentence the case measures, and the verbatim list of
  `.claude/rules/ste.md` covers each of those. `tests/test_foxio_deviations.py` is the
  standing control, because lines 39, 578 and 580 each hold `records the decision` inside a
  literal and that file passes the new case. **An identifier reaches no case either**, so
  `unmarked_decisions`, `DECISION_CITATION`, `DECISION_ISSUE` and the field `decided_by` of
  `ja4plus/fingerprinters/ja4ssh.py` all stay. **The corpus comes from `git ls-files` and it
  walks no directory**, because #473 measured that a walk reads the sources of every live
  worker worktree. The pathspec is `*.py` and it names 227 tracked sources: 31 under
  `ja4plus/`, 191 under `tests/` and 5 under `examples/`, which hold none of the barred word.
  **The package carries its own floor of 25 beside the corpus floor of 120**, because 191
  suite files alone pass the wider floor and a corpus that dropped the package would read no
  comment of the library. **The pattern stays `\bdecisions?\b` and it matches no verb form**,
  so `decides` and `decided` stay, the `decided` schema key of `tests/foxio_deviations.json`
  does not move, and the rule of `CLAUDE.md` that the specification decides intent and schema
  keeps its verb. **25 sources failed the new case before the sweep**, and the sweep took the
  barred noun out of 84 places across them: 9 under `ja4plus/` and 75 across 22 files under
  `tests/`. **A self-review found that 15 of the 84 named something other than a
  determination of the user, and each of the 15 names the mechanism instead.** Round 205 met
  the same class once, at `docs/specs/spec.html:92`, and reverted it there. The other 69
  take the controlled term. **Three sites under `ja4plus/fingerprinters/ja4ssh.py` name the
  endpoint rules and no person**, because `_decide_endpoints` picks the client and the server
  from the port, the handshake and the lower port, and its docstring opens `Three rules
  decide`. Line 160 now reads `move the endpoint pair`, line 208 reads `never from the
  endpoint rules again`, and line 433 reads `the rule that named the server`.
  `tests/test_ja4ssh_server_side.py:147` names the same field and it now reads `names the
  rule that named the server`. **The other 11 stand in
  `tests/test_documentation_fallback_rule.py`, where the word named precedence handed to a
  source.** That file reads the vector fallback, which gives the expected-output files the
  authority over an ambiguous image, and an expected-output file issues no ruling. Each of
  the 11 now reads `authority` or `authority clause`, which is the word that file already
  binds in `AUTHORITY`, `AUTHORITY_SOURCE` and `AUTHORITY_FIRST`. **`decision` reaches no
  case there either**, so the repair states the mechanism rather than restores the barred
  word. **Two
  mutations prove that the case bites, and both are restored.** A comment under the package
  reports ``AssertionError: ja4plus/fingerprinters/ja4l.py names 'decision' at ['ne as a
  reference value. #225 holds the decision'], and the `## Terms` row of 'ruling' rejects that
  word``, and a module docstring under the suite reports ``AssertionError:
  tests/test_ja4x_raw.py names 'decision' at ['the same value, and #267 holds the decision'],
  and the `## Terms` row of 'ruling' rejects that word``. Two floors fail a reader that
  collected nothing, and the package floor reports `the corpus holds 0 sources under
  ja4plus/, below the floor of 25, and the suite alone passes the floor above`. **A change
  under `ja4plus/` is proven and not asserted, and this round repeats the technique of
  #484.** Each of the three changed package files parses at `d0d7c81` and at the head, every
  docstring comes out of both trees, and `ast.dump` reports the two trees identical for all
  three. **The conformance suite reports 1635 passed, 143 skipped and 140 xfailed before this
  round and the same three counts after it**, so no fingerprint moves. **A docstring carries
  no statement, so the coverage count does not move**: `--cov=ja4plus` reports 4316
  statements, 273 missed and 94 percent before and after. The unit suite runs 4355 cases
  before and 4595 after, and the 240 new cases are the 227 parametrized sources, 4 anchors
  and 9 readings of the reader itself. `tests/test_ruling_vocabulary.py` held 142 cases after
  round 205 and it holds 382 now. **One limit of `python_prose` reaches this reader**: a bare
  string below a class attribute is no docstring, because `ast.get_docstring` reads the first
  statement of a node alone. A read of 2026-08-10 counted zero such strings over the 227
  sources, so the limit costs this reader nothing today, and the module docstring states it.
- **One file declares the version, and two gates hold it against the project metadata and
  the changelog** (#67). Round 187. `pyproject.toml` declared `version = "0.6.0"` at line 7
  and `ja4plus/__init__.py` declared it again at line 94, so the two records could
  disagree. `ja4plus/__init__.py` is now the one declaration. `pyproject.toml` names
  `version` in its `dynamic` list and reads the value from `ja4plus.__version__`, so a
  build resolves the version the package declares. **This round declines the
  `importlib.metadata` reader that `docs/specs/features/09-release.md` proposed, and it
  measured three reasons on 2026-08-10.** That call reads the metadata of an installed
  distribution and it does not read the source tree. A checkout that carries no install
  raises `PackageNotFoundError`, so the reader needs a literal fallback, and a fallback is
  the second declaration `FR-release-1` bars. An editable install freezes its metadata at
  install time: with `pyproject.toml` changed to `0.7.0` and no reinstall,
  `importlib.metadata.version("ja4plus")` returned `0.6.0`. That metadata resolves through
  `ja4plus.egg-info` of the working directory, so the answer follows the directory a
  command runs in. **A gate that reads the version out of an install compares a value
  against itself**, because continuous integration installs the project from
  `pyproject.toml`. The two gates read tracked text instead, and the two texts are
  independent inputs. `version_disagreement` of `tests/version_gate.py` holds
  `pyproject.toml` against `ja4plus/__init__.py` for `FR-release-2`, and
  `changelog_disagreement` requires a `## [<version>]` section of `CHANGELOG.md` for
  `FR-release-3`. **Each gate carries a control case that feeds it a contradicting pair and
  reads the message it returns**, because a comparison that is never made reads as a
  comparison that passes. **`setuptools` resolves the attribute from the syntax tree and
  imports no module**, so a build needs neither `scapy` nor `cryptography`; a read of
  2026-08-10 built `ja4plus-0.6.0-py3-none-any.whl` in an isolated build environment that
  holds neither. **The acceptance criterion of `docs/specs/features/09-release.md` now
  counts the declaration and no longer the text `0.6.0`.** #456 measured seven files that
  hold that text and it handed the decision here: five of the seven state in prose what
  version 0.6.0 did, a reader of `docs/migration-0.6-to-1.0.md` needs that prose, and a
  count of the text can therefore never reach one. A read of 2026-08-10 reports one
  declaration file and six files that hold the text. **The closing quote is part of the
  command the criterion names.** `[tool.setuptools.dynamic]` writes
  `version = {attr = "ja4plus.__version__"}`, which states where a build reads the version
  and declares none, so a pattern without the quote reads two files where one declaration
  exists. This round wrote that pattern first and the re-measurement caught it. **A
  self-review of this round found one silent pass, and a case now holds the reader against
  it.** `project_version` searched the whole file for a `version = "..."` line, so a
  `[tool]` table that carried the package version beside a `dynamic` list naming the wrong
  attribute read as agreement and the gate reported nothing. `project_version` and
  `project_version_attribute` each search one table now.
  `test_the_gate_reads_the_version_of_the_project_table_alone` reproduces the state.
  `declaration_files` still searches no single table, on purpose: a second `version` key
  fails the one-file case of `FR-release-1` rather than pass it. **`MEASURED_CRITERIA` of
  `tests/test_criterion_counts.py` now holds no pending criterion**, so the two pending
  cases aggregate over an empty set; `PENDING_CONTROL` feeds the pending reader a criterion
  whose end state this tree holds. `tests/test_installed_wheel.py` reads the version from
  the package rather than from `pyproject.toml`, and a new case reads the version the build
  resolved into the wheel metadata.

- **The `dev` extra states one recorded shape for every entry, and one record holds every
  version** (#446). Round 181. #378 pinned `ruff` alone, so four entries of the `dev` extra
  still floated and two of them had drifted across a major line. **The user ruled the shape
  on 2026-08-10, and this round builds that ruling.** `build`, `pytest` and `pytest-cov`
  each carry an exact version beside `ruff==0.16.2`. `mypy` floats. `requirements.txt` is
  deleted. **`mypy` reads the opposite way from the four pins, on purpose.** A pinned type
  checker falls behind, and a frozen release hides a defect that a later release reports. A
  floating formatter turns a green tree red, which is noisy and safe. A frozen type checker
  keeps a red tree green, which is quiet and unsafe. **The pinned versions are a measurement
  of 2026-08-10 and not a copy of the issue body.** A clean environment that installed
  `pip install -e ".[dev]"` resolved `pytest` 9.1.1, `pytest-cov` 7.1.0, `build` 1.5.0,
  `mypy` 2.3.0 and `ruff` 0.16.2. **Two of those five versions would turn every Python 3.9
  job red, and the pin declines both.** `pytest` 9.1.1 states `requires_python` `>=3.10` and
  `build` 1.5.0 states the same, while `FR-foundation-13` runs the matrix from Python 3.9. A
  read of the PyPI interface reports the newest release of each distribution that carries a
  wheel for Python 3.9 through 3.13: `pytest` 8.4.2, `pytest-cov` 7.1.0 and `build` 1.4.4.
  The extra therefore reads `pytest==8.4.2`, `pytest-cov==7.1.0` and `build==1.4.4`.
  **The deletion left one instruction pointing at a deleted file, and this round repairs
  it.** A read of every tracked file found two: the `ruff` comment of `pyproject.toml` and
  the note under `FR-foundation-8c`. No workflow reads the file, no `Makefile` exists, no
  `tox.ini` exists and `README.md` names it nowhere. **`tests/test_lint_gate_pin.py` widens
  from 6 cases to 30**, because the Notes of #446 asked for one reader over the extra rather
  than a second one. The file keeps its name, because `pyproject.toml`,
  `docs/specs/features/00-foundation.md` and this file each name that path. **The tests came
  first**, and the unrepaired tree failed 18 of the 30, among them
  `AssertionError: the dev extra states no exact version for pytest: 'pytest>=7.0'` and
  `AssertionError: these files name requirements.txt: ['docs/specs/features/00-foundation.md', 'pyproject.toml']`.
  **Eight mutations prove the cases discriminate, and each one isolates to the case it
  targets.** The floating `pytest` specifier restored fails the pin case and the
  installed-release case. A `build` comment that drops `#446` fails the citation case
  alone. A `pytest` comment that drops the word `commit` fails the commit rule alone. A
  `mypy` comment that drops the word `hides` fails the hidden-defect case alone.
  `mypy==2.3.0` fails the floating case alone. A `tox>=4.0` entry appended to the extra
  fails the coverage case alone, at `Left contains one more item: 'tox'`. A restored
  `requirements.txt` fails three cases. An `Install with pip install -r` line appended to
  `README.md` fails the instruction case alone. Each mutation restored from a snapshot of
  the implemented tree, and the restored form passes 30 of 30 every time.
  **The reader reads dependency entries and never every quoted substring**, which is the
  defect #452 records. `_dev_entries` strips the comment lines of the list before it
  collects an entry, and each comment of this round quotes a version. **Two floors fail a
  reader that collected nothing**, because an aggregate over an empty set passes.
  `MINIMUM_DEV_ENTRIES` holds the extra at five entries and `MINIMUM_INSTRUCTION_FILES`
  holds the instruction set at ten files. **A case fails a `dev` entry whose shape no
  decision chose**, so an entry a later round appends reaches
  `test_the_decision_covers_every_entry_of_the_dev_extra` rather than the next install.
  **One statement here reaches no case, and the file states that.** No case reads whether a
  pinned version installs on Python 3.9, because that read needs the package index and this
  suite opens no network connection. `FR-foundation-8d` through `FR-foundation-8g` carry the
  four new requirements. No file under `ja4plus/` changes and no fingerprint moves.

- **`FR-pre-release-validation-16` names a pathspec whose plain reading equals what it
  matches** (#436). Round 170. The requirement named
  `git ls-files 'ja4plus/*.py' 'ja4plus/*/*.py'`, which lists all 31 modules of the
  package. Its first term alone lists all 31 too. **In a default git pathspec, `*` crosses
  `/`, and only `:(glob)` magic stops it at a separator.** A read of 2026-08-09 reports
  four counts: `git ls-files 'ja4plus/*.py'` lists 31, the pair lists 31,
  `git ls-files 'ja4plus/**/*.py'` lists 24, and `git ls-files ':(glob)ja4plus/*.py'`
  lists 7. **The count was right and the rule was not.** The second term read as proof
  that `*` stops at a separator, so the next writer who reasoned from the requirement
  reproduced the defect. #411 and #414 each met that reading, and #414 reported the
  contradiction. The requirement now names `git ls-files 'ja4plus/*.py'` alone, and it
  states the separator rule. New `FR-pre-release-validation-16b` binds the cases, and new
  `FR-pre-release-validation-16c` records the four counts.
  **`tests/test_mutation_sweep_module_list.py` reads the pathspec out of the requirement
  text and runs it.** A requirement that names a pathspec listing a different set than the
  sweep reads therefore fails a case. The file gains four cases. Two compare the file set
  of the stated pathspec against the module set the sweep reads and against the tracked
  Python files of the package. One fails where a term of the pathspec lists no file the
  other terms miss. One reads the separator rule out of the requirement. A floor case
  refuses a pathspec of no term and refuses an empty file set, because a set comparison
  over an empty set passes on its own. **Every case was proved in both directions.**
  Against the unrepaired requirement the redundancy case read
  `AssertionError: the term ja4plus/*/*.py lists no file the other terms miss`, and the
  separator case read that the requirement holds no such sentence. A `**` form restored
  into the requirement failed the two comparison cases, which named the seven
  top-directory modules as extra items, and the revert returned all nine cases to green.
  **`DEFAULT_MODULE_PATTERNS` keeps its two patterns.** It reaches `Path.glob`, where `*`
  stops at `/`, so the sweep needs the depth the requirement needs one term for.
  `.claude/rules/conformance.md` and the acceptance list of
  `docs/specs/features/11-pre-release-validation.md` state the same reading. No file under
  `ja4plus/` changes and no fingerprint moves.
- **A state table reads the clock of the thread that touches it** (#461). Round 171.
  Eight sharded threads wrote a JA4TS value that one thread does not write, and the
  reading is
  `At index 10 diff: '64240_2-1-1-4-1-3_1460_7' != '64240_2-1-1-4-1-3_1460_7_0'` on
  `test (macos-latest, 3.12)`, run `31342645430`, merge commit `d94d8c1` of batch #445.
  The sharded value lost part e, the delay list of the SYN-ACK retransmissions.
  **`BoundedStateTable` held one clock for every thread, and the age pass read every
  entry.** `SynAckTracker.times` runs one pass on every packet and holds a maximum age of
  120 seconds. On the concatenated timeline of `TestTheConcurrencyContract`, packet 578
  opens `('184.150.157.177', 80, '172.16.225.48', 57380)` at 19.2378 seconds and packet
  581 retransmits the SYN-ACK 5.8 milliseconds later. Packet 1773 belongs to another
  connection and another shard, and it stands at 151.678 seconds. It announced its
  timestamp to the shared clock, the pass read 132.44 seconds of age, and it evicted the
  connection. Packet 581 then found no entry, `SynAckTracker.record` returned an empty
  delay list, and `_part_e` wrote an empty string. **The reproduction is three packets on
  two threads and it holds no race**, so it fails every run rather than one run in four.
  **The repair scopes the clock and the pass to the thread.** `on_packet` writes the
  timestamp into a `threading.local`, each entry carries the identifier of the thread that
  read it last, and `evict_aged` passes over every entry of another thread. One thread
  owns every entry it stores, so a caller that runs one thread reads the pass this project
  always ran. **The entry of a thread that ends now stays until the entry count bound
  removes it**, and that bound is the one that holds the memory. **One wall clock serves
  every thread, so the pass still evicts an entry that the wall clock dated, whichever
  thread stored it.** `JA4DBClient` builds the one table that reads the wall clock, and
  its callers share every entry under one lock rather than owning whole connections. A
  self-review found that a pass scoped by thread alone would age out nothing there.
  `FR-concurrency-safety-8`, `FR-concurrency-safety-8a`, `FR-concurrency-safety-8b` and
  `FR-concurrency-safety-8c` state the rule. **`TestTheConcurrencyContract` passed 50 of
  50 consecutive runs on macOS**, against the one failure in four runs the issue records.
  **Nine new cases hold the repair and five live mutations prove them.** Every run cleared
  every `__pycache__` outside `.venv/` and set `PYTHONDONTWRITEBYTECODE=1`, and
  `inspect.getsource` read the loaded source in both directions. The shard filter of
  `evict_aged` removed reads 1 occurrence clean and 0 mutated, and it kills 2 cases. The
  thread clock of `on_packet` removed kills 1 case. The owner write of `__contains__`
  removed kills 1 case, and the owner write of `__getitem__` removed kills 1 case. The
  wall-clock exemption of the pass removed kills 1 case. Every case passes clean and after
  the restore. **No file under `ja4plus/fingerprinters/` changes and no fingerprint
  moves.** A
  replay of all 38 committed captures produced 783 values, and the SHA-256 of that output
  is `04014a1d7a1863bc3244e1348ce61b5f39f9805a988310af657a6a931a2d8907` before the change
  and after it. The conformance suite reports 1532 passed, 143 skipped and 134 xfailed
  against 134 register keys.
- **The mutation sweep builds no mutation inside a type annotation** (#431). Round 168.
  `tests/mutation_sweep.py` built one mutation for each `BinOp` node whose operator sits in
  `BINOP_SWAP`, and `ast.BitOr` is one of them. A type annotation written `str | None` holds
  a `BitOr`, so the sweep changed it to `str & None`. **28 of the 31 modules of `ja4plus/`
  carry `from __future__ import annotations`**, so Python holds each annotation as a string
  and evaluates none of them. A changed annotation reaches no run-time value, and no case can
  fail for it. The three modules that carry no such import hold one annotation node between
  them, the `-> None` of `ja4plus/utils/loopback.py`, and no operator sits in it.
  **#413 measured the cost.** 94 of the 675 surviving mutations of
  `ja4plus/fingerprinters/` sat inside an annotation, and all 94 survived. That is 14
  percent of the survivors of the module group. A reader reads each one and finds no case
  that it can ever fail. **New reader `_annotation_nodes` names the nodes of an argument
  annotation, of a return annotation and of an `AnnAssign` annotation**, in the shape
  `_docstring_nodes` and `_logging_argument_nodes` already set. `generate_mutations` reads
  it for every node kind, because the earlier `skip` set reaches the constant branch alone
  and an annotation holds a `BitOr` that the binop branch reads. **The reader removes 95
  mutations and not 94.** `ja4plus/fingerprinters/base.py:43` holds `-> Literal[False]:`,
  and that constant reaches no run-time value either. `--dry-run --max-per-module 0` over
  `ja4plus/fingerprinters/*.py` reported 1569 mutations before the reader and it reports
  1474 after it. **New file `tests/test_mutation_sweep_annotation_skip.py` holds nine cases
  and every one was proved in both directions.** The five reader cases failed with
  `AttributeError: module 'tests.mutation_sweep' has no attribute '_annotation_nodes'`
  before the reader existed. The three sweep cases failed against a control that reads an
  empty set in place of the reader, one with `assert 4 not in {4, 6, 7}` and one with
  `assert 4 == 1`. A `BitOr` outside every annotation still builds its mutation, so the
  change removes no real mutation. The floor case reads the four `BitOr` nodes of the
  fixture, so a reader that names nothing fails rather than passes an aggregate over an
  empty set. No file under `ja4plus/` changes and no fingerprint moves.
- **The `ruff` pin is exact, so the lint gate cannot change without a commit** (#378).
  Round 161. `pyproject.toml` declared `ruff>=0.6`. `pip` therefore resolved the newest
  release at the moment of each install, and the gate read a different tool on two days.
  The `dev` extra now states `ruff==0.16.2`. **#297 measured the drift on this
  repository.** Against `ruff` 0.14.5 it read 58 `F401` findings, 28 files and 82 `I001`
  findings. Against 0.16.2 it read 54, 27 and 76. The tree did not change and every number
  differed. #297 changed no pin, because the pin sat outside its scope. **The project
  manager ruled the exact pin.** It declined a compatible range and it declined the
  recorded drift. A gate whose result depends on the day it runs measures something other
  than what it names. **The pin moves what this gate installs today not at all.** That is a
  measurement and not an assumption. `pip index versions ruff` reports 0.16.2 as the newest
  release, so the floating specifier already resolved it. Both lint commands report no
  finding before the change and after it. **The pinned release therefore reports no finding
  the floating one did not**, which is the condition the plan asked a worker to report
  rather than repair. **The `dev` extra is the one place a tool reads the version from, and
  three readings state it.**

    1. No file under `.github/workflows/` names `ruff` with a version specifier.
    2. Every job of `.github/workflows/test.yml` installs the extra.
    3. The tracked `requirements.txt` names no `ruff`.

  **New file `tests/test_lint_gate_pin.py` holds 6 cases.** The entry is one exact pin. The
  comment beside it cites #378. That comment states that a version change is a commit. No
  workflow states a version. No second dependency file states one. The installed release
  equals the pin. **The tests came first.** The unrepaired tree failed 4 of the 6 with
  `AssertionError: the dev extra states no exact version for ruff: 'ruff>=0.6'`. **Eleven
  mutations prove the cases discriminate, and each one isolates to the case it targets.** A
  pin of 0.16.1 fails the installed-release case alone. A comment that drops `#378` fails
  the citation case alone. A comment that drops the word `commit` fails the commit rule
  alone. **The comment reader binds to the pin and not to the list.** The pin moved above
  its own comment gives the empty string, and it fails both comment cases. A workflow that
  appends a specifier fails the workflow case alone. A `ruff` line appended to
  `requirements.txt` fails the dependency-file case alone. A second `ruff` entry fails the
  pin case. The floating specifier restored fails the pin case and the installed-release
  case. **Each mutation restored from a snapshot of the implemented tree.** The first
  harness restored from the index instead, and it contaminated six of its own readings.
  **The self-review found three defects in the first form of this file, and three more
  mutations prove the repairs.** All three are the shape this project records most often: a
  case that cannot fail.
  - **A substring test read the comment of the wrong entry.** The reader matched the line
    that held `"ruff`. A decoy `ruff-lsp` entry above the pin, with a one-line comment of
    its own, satisfied both comment cases while the pin carried no comment. `_distribution`
    now compares the whole name, and the decoy fails both cases.
  - **The specifier pattern missed a one-character operator.** It read `[=<>!~]=` and
    demanded a trailing `=`, so `ruff>0.6` escaped it. That is the shape of the specifier
    this pin replaced. The pattern now reads `ruff>0.6`, `ruff===0.16.2` and
    `ruff[extra]==1.0`, and a workflow that appends `"ruff>0.6"` fails the workflow case.
  - **The shared list parser counted a string inside a comment.** `_dependency_block` of
    `tests/test_documentation_site.py` collects every double-quoted substring of the block,
    and the `dev` extra carries comments inside its brackets. It already returned
    `not spec_validation` from the comment beside `build>=1.0`. A comment that quoted
    `"ruff==0.14.5"` would have failed a case on the wording of a comment, which is a check
    a rewording defeats. `_dev_entries` strips the comment lines first, and such a comment
    now moves no case. `_dependency_block` stays correct where it is used, because the
    `docs` list and the runtime list carry no comment inside the brackets.

  **The case that reads the installed release catches a drifted environment.** It skips
  where the environment holds no `ruff`, so a reader of the skip sees the gap. **A case here
  reads no prose.** This entry quotes the pin inside backticks, and no tool installs from a
  record. **`FR-foundation-8b` and `FR-foundation-8c` carry the two requirements.** Two
  behaviour rules of `docs/specs/features/00-foundation.md` state the cost. A pinned tool
  falls behind, and a bump re-measures the lint gate and the `ignore` list of
  `[tool.ruff.lint]`. The `Terms` table gains `pin` and `lint gate`. **Two findings reach no
  repair here, because both sit outside the acceptance criteria of #378.** `mypy>=1.11`
  resolves 2.3.0 and `pytest>=7.0` resolves 9.1.1, so the same defect stands on the rest of
  the `dev` extra. The tracked `requirements.txt` states `pytest-cov>=3.0.0` against the
  `>=5.0` of `pyproject.toml`, and the comment beside that entry states why the coverage
  floor needs 5.0. #446 carries both, and it holds the `mypy` question open rather than pin
  by symmetry. **No file under `ja4plus/` changes and no fingerprint moves.**

- **The record names the two breaking changes it never captured** (#395). Round 141.
  #65 found both gaps while it wrote `docs/migration-0.6-to-1.0.md`, and it stated each one
  in a row rather than hide it. This round records them. **The removal of
  `ja4plus.collector` now holds an entry of this file under round 71**, which
  `docs/specs/spec.md` already carried. **The move of the Python floor holds the new round
  135 in both files**, because neither file recorded it. **A comparison between two records
  finds no change that is absent from both sides.** #302 holds `CHANGELOG.md` and
  `docs/specs/spec.md` to the same round for every entry that exists in both. The two files
  recorded the Python floor nowhere, so they agreed and both were wrong. **New file
  `tests/test_breaking_change_record.py` compares the record against the package instead.**
  It holds the 25 modules of version 0.6.0, which `git ls-tree -r --name-only v0.6.0
  ja4plus/` reports, and it reads each one with `importlib.util.find_spec`.
  `ja4plus.collector` is the one module the package drops. It reads `requires-python` out
  of `pyproject.toml`, and it requires both files to name the value. **Three of the six
  cases failed on the unchanged branch and three passed.** Two mutations prove the cases
  discriminate: a floor of `>=3.10` fails the two floor cases, and `ja4plus/collector.py`
  restored from the tag fails `test_a_removed_module_reaches_no_importer`. **A sweep of `v0.6.0..HEAD` found no
  third gap**, and the pull request holds the whole table. **No file under `ja4plus/`
  changes and no fingerprint moves.**

- **BREAKING — `requires-python` moves from `>=3.8` to `>=3.9`** (#76). Round 135.
  **This entry is the record that was missing.** Commit `02ee772` raised the floor on
  2026-08-06, and no round recorded the move. Round 4 covers Epic 0 and it names #27 alone.
  Python 3.8 reached its end of life in October 2024. **A user on Python 3.8 cannot install
  version 1.0.0**, because `pip` reads `requires-python` and refuses the distribution. The
  `Programming Language :: Python :: 3.8` classifier left `pyproject.toml` in the same
  commit, and `README.md` states the same floor. Continuous integration runs Python 3.9
  through Python 3.13. #65 found the gap while it wrote `docs/migration-0.6-to-1.0.md`, and
  #395 records it here. `tests/test_breaking_change_record.py` reads the value of
  `requires-python` and requires both files to name it.

- **The README states eleven of the twelve FoxIO methods, the two contracts and the four
  default bounds** (#62). Round 136. The README claimed "all ten JA4+ methods". FoxIO
  publishes twelve, and `technical_details/README.md:5-16` at the pinned commit lists
  JA4LS and JA4TScan as rows of their own. **The claim was false in two directions**: the
  project builds no JA4TScan, and it builds JA4LS, which the table never named. **The
  issue body and `docs/specs/features/08-documentation.md` each say ten of the twelve,
  and eleven is the number.** `JA4LFingerprinter` writes both `JA4L-C=` and `JA4L-S=`, so
  ten fingerprinters carry eleven methods, and the count of ten counts fingerprinters.
  `docs/specs/spec.md:42` already read eleven. The method table now holds twelve rows and
  an `Implemented` column, and JA4TScan alone reads `No`. **The README states the four
  default bounds in one table**: 10000 entries and 600 seconds for a state table, 10000
  connections and 300 seconds for the monitor. **The concurrency contract and the
  independent-implementation sentence were already present**, so two new cases record
  that rather than change prose. `tests/test_readme_contracts.py` holds fifteen case
  functions, and each reads its number out of `ja4plus/` instead of restating it. Four
  mutations prove them, and the mutation of `DEFAULT_MAX_CONNECTION_AGE` to 900 in the
  code is the one that proves the bound cases read the code. **The self-review then
  evaded three of the cases**, with a name left in a comment, a fresh wording of the
  coverage claim, and a sentence that undercuts itself while keeping the words. All
  three now fail, and two cases were added that tie the prose count to the table. No file under `ja4plus/`
  changes and no fingerprint moves.

- **Four QUIC and certificate readers name the errors they expect, and ten wide catches
  state why they stay wide** (#319). Round 133. `grep -rn "except Exception" ja4plus/`
  reads 14 sites across five files. **#319 is a reading of all fourteen, and it narrows
  the four that `CLAUDE.md` binds.** A parser that cannot read a packet returns nothing,
  and it does not raise. `decrypt_quic_initial_crypto`, `decrypt_quic_server_initial_crypto`
  and `parse_quic_initial` of `ja4plus/utils/quic_utils.py` now name `IndexError`,
  `ValueError` and `InvalidTag`. `compute_ja4x_from_pem` of `ja4plus/__init__.py` now
  names `ValueError` and `x509.InvalidVersion`. **`InvalidTag` and `InvalidVersion` each
  inherit `Exception` and not `ValueError`**, so a list of `ValueError` alone drops a real
  packet and a real certificate. A fuzz of 90000 datagrams and a second fuzz of 40005
  decrypted payloads measured the set. A bound of 16384 bytes on the reassembled
  ClientHello proves that `struct.error` reaches no site. **The three sites of
  `ja4plus/processor.py` hand each failure to the caller, and #45 decided that.** The five
  sites of `ja4plus/cli.py` and the two of `ja4plus/ja4db.py` report a failure and return.
  Each of those ten now carries a comment that states the reason.

- **The QUIC frame reader returns the frames it read when a CRYPTO frame is truncated**
  (#382, absorbed by #319). Round 133. The CRYPTO branch of `parse_crypto_frames` read a
  varint behind the frame type byte and guarded no index. A plaintext that ends on that
  byte made `_decode_varint` raise `IndexError`. **Two of the three callers call that
  reader outside their handler**, so the error reached the caller of a parser, which
  `CLAUDE.md` rule 2 forbids. **The defect is remotely triggerable by construction**,
  because the Initial keys derive from the destination connection ID that the packet
  carries in the clear. The branch now holds the guard its own ACK branch already used.
  The defect predates #319, and the same datagram raises the same error against the base
  commit. **No fingerprint moves, and the conformance suite reports 134 xfailed against
  134 register keys.**

- **JA4L emits one server value for one connection, and the six open JA4L register
  entries now hold a live owner** (#272). Round 130. `ja4plus/fingerprinters/ja4l.py`
  returned the server value on every SYN-ACK, so a retransmitted SYN-ACK repeated the
  value the first SYN-ACK gave. A retransmitted SYN-ACK moves neither the server
  measurement point nor the server TTL, so the repeat described no second measurement.
  **`ssh2.pcapng` stream 15 is the one vector that reaches the rule**: the FoxIO Python
  file holds `JA4L-S=6252_58` once, and `ja4plus` produced it twice. A replay of the 38
  committed captures moved exactly one value, and it is that duplicate. No JA4L value
  moved on any other capture. **#272 declines five of the six entries instead of
  repairing them, because the comparison is unreachable and not satisfied.**
  `CVE-2018-6794.pcap`, `https-connect.pcap` and `tls-handshake.pcapng` publish no JA4L
  key at all, because `python/ja4.py:339` runs
  `delete_keys(['JA4L-S','JA4L-C'], final)` when the generating run names another
  method. This project was never emitting more than the reference. The reference
  published nothing to compare. `tests/foxio_deviations.json` falls from 135 keys to
  134, and the conformance suite falls from 135 `xfailed` to 134.
- **`ruff` enforces the F401 rule, and 54 unused imports are gone** (#297). Round 131.
  `pyproject.toml` no longer holds `F401` in the `ignore` list of `[tool.ruff.lint]`.
  **Every count the issue recorded is stale.** The issue read 58 findings across 28
  files on `issue/47-py-typed` at `ruff 0.14.5`, and this round reads **54 findings
  across 27 files** on `batch/362-hygiene-three` at `ruff 0.16.2`. The `ignore` comment
  recorded 82 I001 findings, the rule reports 76, and the comment now states 76.
  **`ruff --fix` decides no removal here, because an unused import is not always
  unused.** This round classified all 54 first, against five shapes: a side-effect
  import, a re-export, a `TYPE_CHECKING` import, a test helper, and a genuinely unused
  name. All 54 are genuinely unused. No consumer imports a flagged name from a flagged
  module, and no file that holds a finding declares `__all__` or a `TYPE_CHECKING`
  block. **No import statement under `ja4plus/` loses every name**, so every
  `scapy.all` line keeps `Packet` and no module-level side effect disappears. 15
  findings sit under `ja4plus/fingerprinters/` and `ja4plus/utils/`, and the
  conformance suite proves each removal inert: 1531 passed, 143 skipped and 135 xfailed
  before the change and after it, against 135 register keys. The unit suite reports
  2212 passed, 2 skipped, 8 xfailed and 96 subtests before and after. Coverage holds at
  93, and the missed line count stays at 287. **No fingerprint moves.**

- **The lookup cache remembers no key it evicts, and it saves 16.06 MiB** (#359).
  Round 129. `StateTable` remembers the key of every entry it evicts, and that memory
  buys `returned_connections`. `Processor.stats` collects the state tables of the
  fingerprinters, and `JA4DBClient` is no fingerprinter, so nothing under `ja4plus/`
  reads the count for the lookup cache. `BoundedStateTable` now takes
  `track_evictions`, it defaults to True, and every existing caller keeps the statistic
  it had. The lookup cache is the one caller that states False. **A full lookup cache of
  100000 entries falls from 47.06 MiB to 31.00 MiB under `tracemalloc`.** It falls
  from 44.66 MiB to 28.60 MiB under `sys.getsizeof`. The two methods agree on the saving to
  0.00 MiB. The eviction count stands, so FR-concurrency-safety-12 holds for this table,
  and the invariant `inserts == entries + evictions + removals` holds. **#279 measured
  the 512 MiB ceiling case without a lookup cache**, so this saving moves none of its
  four runs. No file under `ja4plus/fingerprinters/` changes, no fingerprint moves, and
  the register holds 135 keys against 135 xfailed. **A first form of the new cases
  turned the resident-memory control of #279 red**, because each one loaded the whole
  mapping file into the session. The cases now patch `load_mapping_file` to an empty
  mapping. A deselect run proves that the production change causes none of it.

### Fixed

- **The documentation extra pins a `mkdocstrings` the site can build with** (#391).
  Round 140. `mkdocstrings==1.0.6` installed and the build then failed with
  `ModuleNotFoundError: No module named 'mkdocstrings.handlers'`.
  `mkdocstrings_handlers/python/handler.py` of the 1.x line imports that module, and
  `mkdocstrings` 1.0.0 removed it. The pin is now `mkdocstrings==0.30.1`, and no other
  version moves. **An exact pin can still be an incompatible pin**, which is why
  `test_every_documentation_dependency_pins_one_version` passed while the site did not
  build. **Two records measured the wrong artifact.** #64 built the site inside a virtual
  environment that an earlier resolution had already filled. The gate then repeated that
  measurement in the same environment. Nobody installed the committed set from
  scratch. `.github/workflows/docs-build.yml` installs the `docs` extra alone into an
  empty environment, runs `mkdocs build --strict`, and reads the `Processor` docstring
  and the ten one-shot functions back out of the generated HTML. It runs on a change to
  `pyproject.toml`, to `mkdocs.yml` or to `docs/`. **The steps of the job run red on
  `da2338d` and green on the repair**, on macOS with Python 3.11 and on Linux with Python
  3.12. `test_the_mkdocstrings_pin_holds_the_handler_module_its_handler_imports` states
  the upper bound as text, so a reader of `pyproject.toml` alone still sees it. No file
  under `ja4plus/` changed and no fingerprint moved.
- **Every entry of this file states the round its specification row states** (#302).
  Round 134. Eight entries read `Round TBD` while `docs/specs/spec.md` had already
  assigned their round. A reader who follows such an entry reaches nothing, and version
  1.0.0 is close. **Each entry names the round its row records, and this repair invents
  no number, adds no row and moves no number.** Three entries of Epic 4 name round 90,
  which is the Epic 4 shipment row and already records all three pieces of work in the
  words the entries use. #258 settled that shape, because a repair folds a detail into
  the shipment row and renumbers no row. The other five name rounds 122, 118, 122, 104
  and 102. **Each match reads what the two records state and not the issue number**,
  because #59 carries two entries against one round, and rounds 123 and 124 are the rival
  candidates and each is already taken, 123 by #364 and 124 by #368. **No prose of the
  eight entries changes**, and the eight lines differ by the round word alone.
  `tests/test_changelog_round_agreement.py` holds the invariant. **It bars no `TBD`.** A
  guard that barred the literal word would fail on every integration branch, because the
  batch model requires a member to write it and the project manager to assign the number
  at the batch gate. The guard instead compares the two files against each other, so the
  ten unassigned entries of this branch stay untouched. **Five of the eight orphans hid
  behind a defect in the guard itself.** The round pattern read a literal space, the file
  wraps at 90 columns, and `Round` therefore ends one line and `  TBD.` opens the next on
  five entries. The parser read 36 entries where 41 exist and skipped all five, so the
  guard reported green over the defect it exists to report. **A comparison that never
  runs reads as a comparison that passes**, and this project records that fault sixteen
  times. **The floor recorded the fault rather than the fault reporting the floor**: it
  read 36, which is the count the broken parser produced, so it could never fire. It now
  reads 41 from the corrected parser. Seven mutations prove the guard, and the two that
  wrap a round sentence are the pair the first five could not reach. No file under
  `ja4plus/` changes and no fingerprint moves.

- **The marker rule states the decided-entry count the register holds, and a case
  holds it there** (#345). Round 132. The `## The marker rule` section of
  `tests/foxio_deviations.py` read `38 of the 128 decided entries`. The register holds
  134 decided entries of 134 keys, measured on the base commit `f238c15`. **The
  denominator went stale twice**, because nothing measured it. #341 found the first
  drift at 129. #272 then removed one entry and decided five inside this batch. **The
  numerator of 38 was correct**, and the 38 are still the 34 entries of #138 and 4 of
  the 5 entries of #151. `TestTheMarkerRuleCounts` in `tests/test_foxio_deviations.py`
  now reads the two counts out of the prose and measures them against the register. The
  next move of the register therefore fails a case, where the count sat unmeasured in a
  docstring before. The case failed on the unchanged prose with `assert 128 == 134`.
  Three mutations prove that it fails when the register moves and the prose does not,
  and each run restored the file it moved. No register entry changed, no file under
  `ja4plus/` changed, and no fingerprint moved.
- **The `capability` field alone bars the rows of #129** (#347). Round 127.
  #341 shipped the field on all 135 register entries and reported that it could not
  prove the one thing it exists for. **The bar stood twice**: once in the field, and once
  in an absent measurement. #334 measured the 35 source values of #129 and left them out
  of `SOURCE_VALUES`, and `test_no_measured_row_records_a_capability_decline` asserted
  the exclusion. Flipping the field on a #129 entry therefore moved nothing, and no case
  failed. **This round measured the 35 rows against the pinned FoxIO checkout**
  `27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8` and put them in the table. It resolved every
  Wireshark frame number against its capture with `scapy` and read the 5-tuple, which is
  the method #334 recorded. **The reading corroborates itself**: all 16 Wireshark JA4H
  values and all 3 Wireshark JA4X values equal the FoxIO Python values at the same
  occurrence. Two of the 37 rows carry no source value, and they are
  `chrome-cloudflare-quic-with-secrets.pcapng/0:57098/JA4X.1` and `JA4X.2`. Neither the
  Rust snapshot nor the Wireshark file holds a JA4X value for that capture.
  **The reach holds at 6 rows, and the measurement the field now permits reads 25.**
  With `capability` false on all 43 #129 entries, live on disk, the reach rises from 6 to
  25 and returns to 6 after the restore. On the base file the same flip reads 6 and 6.
  The 19 rows that enter are the 16 JA4H_ro rows and the 3 JA4X rows; the 16 JA4H rows
  stay out because the Rust value and the Wireshark value differ.
  `test_no_measured_row_records_a_capability_decline` is renamed to
  `test_every_measured_capability_row_names_the_issue_the_bar_exists_for`. The new name
  holds the one meaning the exclusion did not carry: a measured capability row names
  #129, and a row under another issue reaches a bar no measurement has read. No file
  under `ja4plus/` changes, no register entry changes, no fingerprint moves, and the
  register holds 135 keys against 135 xfailed.

- **Every Changelog round number of the specification names one row** (#258). Round 128.
  `docs/specs/spec.md` carried the number 9 on two rows, and a round number is a citation
  target. **The two rows are not two rounds.** One row records the shipment of Epic 1
  batch 1, and it names #80 as a member. The other row details #80 on the same date.
  **The repair folds the detail row into the shipment row, and it renumbers no row.** The
  fold preserves every sentence of the folded row. **A round number is an identifier, and
  it states no order.** The date column carries the order. Rounds 10 through 124 are all
  taken, so no free number sits beside the number 9. A renumber of the rows above it
  would break every citation of a round number. Those citations carry weight: round 67
  holds the #226 part e decision, and #215 and #226 cite it. **Three premises of the issue
  were stale, and this round measured all three again.** The ruling named `spec.md:542`
  and `:546`, and the rows were at 569 and 573. The ruling named 88 as the highest round,
  and the highest was 124. The ruling searched `[Rr]ound 9\b` and found no citation. That
  pattern misses the one citation that exists. Round 12 closed with "The rounds below hold
  two entries numbered 9". The fold makes that sentence false, so round 12 now records the
  repair. `tests/test_specification_changelog.py` holds the invariant. Both of its cases
  fail when the duplicate returns. No file under `ja4plus/` changes, no fingerprint moves,
  and the register holds 135 keys against 135 xfailed.

- **The example that a merge restored is absent again** (#368). Round 124.
  #56 removed `examples/monitoring_daemon.py` and added
  `tests/test_watch_capture.py::TheExampleDaemonIsAbsent`, which asserts that the file
  stays absent. `batch/322-hygiene-two` forked from `dev` before that case landed, so
  its own run never collected the case, and its merge `8b87c20` restored the file. **Both
  parents of the merge were green and the merged tree was not**, because the file and the
  case live in different directories. `dev` then ran red across `35bdfab` and `8ef8acc`.
  The case
  fails on the base commit `8ef8acc` and passes after the removal. `ja4plus watch` is
  the supported monitor, and `docs/usage.md` documents it. No file under `ja4plus/`
  changes, no fingerprint moves, and the register holds 135 keys against 135 xfailed.
- **The statistics interval cases state the schedule rather than sample it** (#369).
  Round 125. `TheReporterWritesOneLinePerInterval` started the reporter at a 0.05 second
  interval, slept a fraction of a second, and counted the lines that arrived. That count
  measures how promptly the host schedules a thread. The `macos-latest, 3.12` job of the
  run for `8ef8acc` read 2 lines where the case asked for 3, and `dev` went red on a
  package that holds no defect. `StatisticsReporter` gains a `wait` parameter, which
  receives the interval and returns True when the stop arrives. The default waits on the
  stop event, and `ja4plus watch` passes no other call, so the shipped behaviour is
  unchanged. Each case now drives the reporter from a scripted wait and reads an exact
  line count. The class asserts the interval the reporter passed to the wait, which is
  what FR-live-capture-9 states, and it sleeps not at all.

- **The Zeek reference page reads the current comparison** (#327). Round 113.
  `docs/specs/foxio/zeek.md` read as though #214 were open, in three places. #214 made
  JA4SSH emit the window a connection holds open when the capture ends, so `ssh2.pcapng`
  now produces `c36s52_c42s76_c51s2` as its second value, which the Zeek baseline holds.
  The re-run against the pinned FoxIO checkout prints 98 rows, of which 63 match and 35
  differ, where round 52 read 98 rows, 62 match and 36 differ. **The page now names the
  Changelog round of every run it cites**, so a reader can tell a stale count from a
  current one. **One value rating no longer follows from its evidence, and #327 leaves it
  `Undecided`**: the JA4SSH baseline was `Blocked` on #214, and the replacement rating is
  a precedence question the user decides. **#332 answers that question.** No file under
  `ja4plus/` changes, no fingerprint moves, and the register holds 135 keys against 135
  xfailed.

- **The Zeek baseline comparison script runs again, and a case now runs it** (#324).
  Round 112. `tests/compare_zeek_baselines.py` read the composite `source` field that
  #49 removed, so the script raised `KeyError` on the first output line it parsed. The
  reader now reads `src_ip`, `src_port`, `dst_ip` and `dst_port`, which
  `docs/output-schema.md` states, and `split_source` goes away because nothing needs it.
  The reader also reads `schema_version` first and stops on a version above 1, which the
  same page states. **The script is evidence-producing tooling, not dead code**:
  `docs/specs/foxio/zeek.md` rests on it, and #198, #226 and #276 reason from its
  readings. `tests/test_compare_zeek_baselines.py` runs the script end to end over
  `dhcp.pcapng`, so a later schema change fails a case instead of breaking the script in
  silence. No fingerprint moves, no output field changes, and the schema version stays 1.

### Changed

- **The package states a memory ceiling of 512 MiB** (#279). Round 126. One
  `Processor()` at the shipped defaults reads 1000000 packets across 100000 distinct
  connections and holds resident memory below 512 MiB. Four runs measured 383.47 MiB,
  388.25 MiB, 392.05 MiB and 394.94 MiB, and the highest is 77 percent of the ceiling.
  `README.md` and `docs/api_reference.md` each carried the sentence "This package states
  no memory ceiling", and each now states the number, the defaults the ceiling holds at,
  and the boundary of the claim.
  `docs/specs/features/03-concurrency-safety.md` states the whole measurement. **The
  ceiling covers that packet run and no longer run.** Each fingerprinter keeps every
  fingerprint it produces and that list holds no bound, so resident memory keeps rising
  after every state table settles, at about 23 MiB for each 100000 packets. The same
  traffic passes 512 MiB at 1500000 packets, where it reads 513.06 MiB. New file
  `tests/memory_ceiling_run.py` measures one packet run in an interpreter of its own,
  because `resource.getrusage(RUSAGE_SELF).ru_maxrss` reports the high-water mark of the
  whole process. No file under `ja4plus/` changes and no fingerprint moves.
  **The two controls beside the ceiling now read the current resident set, because two
  high-water marks subtract to no growth.** A mark rises and never falls, so the
  difference between two of them states `max(0, later mark - earlier mark)`. The import
  of scapy reaches a mark on Ubuntu that the traffic run then stays below, and the four
  Ubuntu jobs of pull request #384 read `idle_mib 154.7` and `peak_mib 154.7` for a run
  that allocated tens of MiB. The ceiling itself is a claim about the mark and it stands
  unchanged, and the run now also reports `idle_resident_mib` and `final_resident_mib`
  from `/proc/self/statm`, or from `ps` on Darwin. `traffic_growth_mib` refuses a
  high-water pair as a void measurement, and `TestTheGrowthReading` measures that refusal
  against the Ubuntu numbers on every platform.

- **The documentation states what a fingerprint is evidence of** (#343). Round 110.
  ja4plus adds no plausibility guard, so a structurally valid ClientHello produces a
  fingerprint whatever its body holds. This change records the behaviour and changes
  none of it, so no file under `ja4plus/` moves. A fingerprint is evidence of the bytes
  the packet carried, and it is no evidence of a real client. `README.md` and
  `docs/output-schema.md` now
  state the property where a user reads it, and the `Divergence register` of
  `docs/specs/spec.md` holds the measurement.
- **The register records the kind of every decline** (#341). Round 116.
  `tests/foxio_deviations.json` carries a `capability` field on all 135 entries, and
  `CAPABILITY_DECLINES` is gone from `tests/test_precedence_exception.py`. #334 shipped
  bar 1 of the precedence exception as a constant set of issue numbers, so a new
  capability decline would have reached the exception unless somebody edited a test that
  named it nowhere near the decline. **`true` records a capability this project chose not
  to build, and `false` records a disagreement about the value.** `tests/foxio_deviations.py`
  reads the field beside `decided` and states the default in the schema, and
  `unrecorded_kinds` requires the field on every decided entry. **43 entries record a
  capability decline, and all 43 name #129**, which the recorded cause of each of the 135
  entries decides. No entry was undeterminable. **The reach of the exception is 6 rows
  before and after**, and the six rows are unchanged. No fingerprint moves, no file under
  `ja4plus/` changes, and no vector is adopted.

- **The precedence exception is source-neutral** (#334). Round 115.
  `.claude/rules/external-apis.md` wrote the exception of #332 for the Zeek baseline
  alone, because that was the case #327 raised. Where `tests/foxio_deviations.json`
  declines the FoxIO Python value under a decided entry, **any other FoxIO implementation
  may hold the reference value** for that method on that connection. **Two bars stand
  above the rule.** A decline that records a capability this project chose not to build
  reaches no row, and #129 is that case: `ja4plus` reads no encrypted request by
  decision. Where the remaining FoxIO sources hold different values, no source holds the
  reference and the row stays declined. **The exception reaches 6 rows of the 135 the
  register holds**, where the widened rule before the bars reaches 58.
  `tests/test_zeek_precedence_exception.py` becomes `tests/test_precedence_exception.py`
  and measures the reach against every source. **Three findings came out of the search.**
  The register records no field that separates a value decline from a capability decline,
  and the rule states a proposal for one. `gre-erspan-vxlan.pcap/0:65174/JA4T.1` carries
  the value form and declines no Python value, so the rule now reads that fact from the
  vectors. The Wireshark dissector appends the third part that bars a Zeek JA4L value,
  which the bar does not name; #225 records that this project adopted the `quic` marker
  from the dissector on purpose, so nothing there changed. **No vector is adopted, no
  register entry changes, no file under `ja4plus/` changes, and no fingerprint moves.**

- **A declined FoxIO Python value forfeits its precedence** (#332). Round 114.
  `.claude/rules/external-apis.md` states that `python/test/testdata/` decides where it
  and a Zeek baseline both hold a value for one method on one connection, and it named no
  exception for a value this project already ruled wrong. The rule now carries one
  exception: where `tests/foxio_deviations.json` declines the Python value under a decided
  entry, a Zeek baseline may hold the reference value for that method on that connection.
  **Python keeps its precedence everywhere else.** **The condition is one recorded decline
  that names an issue, and no reading of which value looks right reaches it.** An
  undecided entry is an open question, and the exception passes over it.
  `docs/specs/foxio/zeek.md` now rates `Scripts.ja4-ssh2/ja4ssh.log` Medium and states the
  reason, where #327 left it `Undecided`. `tests/test_zeek_precedence_exception.py`
  measures the reach: the exception reaches 1 row of the 135 the register holds, and that
  row is `ssh2.pcapng/14:57377/JA4SSH.2` under #97. **No baseline is adopted as a vector**,
  no file under `ja4plus/` changes, and no fingerprint moves.

- **The vocabulary settles one word for the serialized output line** (#306). Round 111.
  The `## Terms` table of `docs/specs/spec.md` listed `record` in the `Do not use`
  column of `result`, and `ja4plus/output.py` used it as a noun in five places. #50
  found that and reworded its own page rather than the shared table. The table now holds
  the term `output line`, whose `Do not use` column names `record`, `result` and
  `entry`. **A result and an output line are two things.** A result is one fingerprint
  one method produced. An output line carries every field of the result, plus
  `schema_version` and `identified_as`, which the command-line program owns. The word
  now reads the same way in `ja4plus/output.py`, `ja4plus/cli.py`, `README.md`,
  `tests/test_output_schema.py`, `tests/test_cli.py`, `tests/test_parity.py`,
  `tests/compare_zeek_baselines.py` and `examples/monitoring_daemon.py`.
  `docs/output-schema.md` already used it and needs no change. The `json` format writes
  one output line as one JSON object, and the `csv` format writes it as one row, so the
  identifier for a parsed line is now `json_object`. **The word `record` keeps two other
  meanings that this term does not touch**: the verb, as in `#215 records the reading`,
  and the TLS record of RFC 8446. **No field name and no column name moved.**
  `schema_version` stays 1, `CSV_COLUMNS` holds the same eleven names in the same order,
  and `ja4plus.__all__` names the same 25 entries. A replay of the 38 committed captures
  in all three formats produces 114 runs, 2466 output lines and 0 differing bytes
  against the base. Both suites report the counts of the base: 1839 passed and 8
  xfailed in the unit suite, and 1531 passed, 143 skipped and 135 xfailed in the
  conformance suite, against 135 keys in `tests/foxio_deviations.json`.

### Added

- **The site carries a page per method, the output schema and the migration page**
  (#65). Round 139. `docs/methods/` holds eleven method pages and an index. **FoxIO
  publishes twelve methods, this project implements eleven, and ten fingerprinter classes
  carry the eleven**, because `JA4LFingerprinter` writes `JA4L-S=` at
  `ja4plus/fingerprinters/ja4l.py:446` and `JA4L-C=` at `:482`. The set was measured
  against `__all__`, against `VALID_TYPES` of `ja4plus/cli.py:51` and against the README
  table of #62, and the three agree. **JA4TScan reaches no method page**, because this
  project declines it, and `docs/methods/index.md` holds the twelve-row table and states
  the decline. **Every value on a method page is a claim, and
  `tests/test_method_pages.py` holds 144 cases against the code.** Each page carries a
  `## The facts` table that a parser reads: the `--types` token against `VALID_TYPES`,
  the class and the one-shot function against `__all__`, the hash rule against the
  `hexdigest()[:12]` its own module holds, and the FoxIO file against the inventory of
  `docs/specs/foxio/README.md`. **The example table of each page names a committed
  capture and a value, and the case runs the capture and compares.** 142 of the 144 cases
  failed on the unchanged base, and five mutations prove they discriminate.
  **`docs/output-schema.md` already existed, so this round extended it rather than adding
  a second schema page.** Its `## The raw forms` table was prose that no case read, and a
  case now runs the capture of each method page and compares the two raw fields. A
  `## The method of each output line` section links the ten `type` values to the eleven
  pages. `docs/concurrency.md` restates the contract of `README.md`, and two cases read
  the two default bounds out of `ja4plus/utils/state_table.py`.

- **The site carries a migration page for the move from version 0.6.0 to version 1.0.0**
  (#65). Round 139. `docs/migration-0.6-to-1.0.md` lists eleven breaking changes with the
  old form, the new form, the reason and the round, plus the seven fingerprints that
  move. **The issue body listed five breaking changes and the record holds eleven.**
  **Two gaps in the record are findings and this round repairs neither.** `CHANGELOG.md`
  holds no mention of `ja4plus.collector`, which round 71 of `docs/specs/spec.md` records
  alone. **The Python floor moved from 3.8 to 3.9 and no Changelog round records it in
  either file**; it shipped in commit `02ee772` under #76, and round 4 names #27 alone.
  The migration page states that gap in its row rather than hide it. FR-documentation-13
  belongs to #66, so this round writes no release notes.

- **The documentation site builds from the Markdown files that already exist** (#64).
  Round 137. `mkdocs.yml` at the repository root configures MkDocs 1.6.1 with the
  Material theme 9.7.7. `docs_dir` is `docs/`, so no page moves. Build the site with
  `pip install -e ".[docs]"` and `mkdocs build --strict`. `docs/specs/` stays out of the
  site, because the specification package is design material. The new `docs` extra holds
  every generator, and no entry of it reaches the runtime dependencies, so a user who
  installs `ja4plus` installs no site generator. Every version in the extra is exact.

- **The site carries an API reference the docstrings generate** (#64). Round 137. The
  five pages under `docs/reference/` name objects rather than describe them, and
  `mkdocstrings-python` 1.15.0 reads the docstrings of the source, so the reference
  cannot fall behind the code. The reference covers `Processor`, `ProcessorStats`,
  `FingerprintResult`, the ten fingerprinter modules and the lookup.

- **A broken internal link fails the documentation build** (#64). Round 137.
  `strict: true` fails the build on a warning, and `validation.links.anchors: warn`
  raises a broken anchor from information to a warning. Without the second setting the
  site builds while an anchor is dead. A link changed to a page that does not exist and
  a link changed to an anchor that does not exist each abort the build with exit code 1.
  `tests/test_documentation_site.py` carries the same check inside the unit suite, which
  installs no site generator. One of its cases is stricter than the build: a link into
  the excluded `docs/specs/` returns a 404 on the published site, and
  `mkdocs build --strict` reports it at the information level and still succeeds.

- **A `LookupResult` supports item access by field name** (#364). Round 123. Version
  0.6.0 returned a dict with the keys `application`, `type` and `notes`, and #59 replaced
  it with a frozen `LookupResult`. A caller that reads `result["application"]` keeps
  working for one major version, and that read emits a `DeprecationWarning` that names
  the attribute to read instead. Every key version 0.6.0 published names a field of
  `LookupResult`, so no key returns the value of another field. A key that names no field
  raises `KeyError` and emits no warning. Item access reads a field and writes none, so
  a `LookupResult` stays frozen. `FingerprintResult` holds the same behaviour from #44,
  under `FR-typed-api-5` and `FR-typed-api-6`.

- **`JA4DBClient.lookup_many` identifies many fingerprints in one call** (#59). Round
  122. It accepts a sequence of fingerprints and returns one entry per fingerprint. A
  miss holds `None`, so a caller reads one entry for every fingerprint it passed. The
  returned mapping keys the fingerprint, so a sequence that repeats a fingerprint holds
  one entry for it. The call reaches the lookup service under the rule that `lookup`
  holds, and under no other rule. A client built with `allow_remote=False` sends nothing,
  whatever count of fingerprints the call carries. A client built with
  `allow_remote=True` sends one request for each fingerprint the mapping file holds no
  entry for. The lookup cache holds a miss as well as a hit, so a repeated fingerprint
  costs one request and no more.

- **`--lookup-remote` and `JA4PLUS_DB_LOOKUP` ask for the remote lookup** (#58). Round
  118. `--lookup` reads the bundled mapping file and makes no network request.
  `--lookup-remote` identifies each fingerprint, and it sends every fingerprint the
  mapping file holds no entry for to `https://ja4db.com`. It asks for the lookup as well
  as for the disclosure, so an operator who passes it needs no `--lookup`.
  `JA4PLUS_DB_LOOKUP=1` permits the same request, for an operator who runs a command line
  another program builds. The variable permits the request on the value `1` and on no
  other value, and it asks for no lookup. The option and the variable each permit the
  request, and neither one refuses it, so `JA4PLUS_DB_LOOKUP=0` cancels no option. The
  command writes one notice to standard error for each run that permits the remote
  lookup. The notice names the lookup service and the two ways to stop the request, and
  it appears once whatever count of fingerprints the run looks up. Where the operator
  asks for the remote lookup and the `requests` package is absent, the command names the
  `lookup` extra and ends the run with the status 1.

### Changed

- **A lookup result is a frozen `LookupResult` and it records its source** (#59). Round
  122. Through version 0.6.0 `JA4DBClient.lookup` returned a dict with the keys
  `application`, `type` and `notes`. It now returns a frozen `LookupResult` that carries
  the same three fields plus `source`, so a caller reads `result.application` where it
  read `result["application"]` before. `LookupResult` of `lookup.go:23` carries the three
  fields, and `CLAUDE.md` parity rule 2 adopts them. The `source` field holds `embedded`
  for the mapping file that ships inside the package, `cache` for the file that
  `ja4plus db update` wrote to the cache directory, and `remote` for the lookup service.
  An analyst needs to know where a name came from to judge how much to trust it. The
  command-line output schema is unchanged, because the command writes the application
  name alone.

- **`ja4plus db update` writes to the cache directory, and the client prefers that file**
  (#61). Round 121. Through version 0.6.0 `db update` wrote the download over
  `ja4plus/data/ja4plus-mapping.csv` inside the installed package. That directory may be
  read-only, several users may share it, and the next `pip install` discards the file.
  `db update` now writes `ja4plus-mapping.csv` to the platform cache directory:
  `$XDG_CACHE_HOME/ja4plus` or `~/.cache/ja4plus` on Linux, and
  `~/Library/Caches/ja4plus` on macOS. It writes a temporary file and renames it, so a
  reader sees the whole new file or the file the last run wrote. It leaves the installed
  package byte for byte as it was. `JA4DBClient` and `ja4plus db info` now read the
  cached mapping file when one exists, and the bundled mapping file otherwise. A cache
  file that is empty, corrupt or unreadable falls back to the bundled file, and the
  client reports the problem at `WARNING`. `db info` reports the source on its first
  line, as `embedded` or `cache`, and it names the mapping file path on the second. The Go
  port publishes the value `embedded` for the file that ships inside the package, at
  `lookup.go:31`, and `CLAUDE.md` parity rule 2 adopts it. The prose of this project still
  calls that file the bundled mapping file. `db info` wrote the FoxIO address on a line
  named `Source` through version 0.6.0, and that line is now named `Mapping`. Where the
  source is `embedded`, `db info` names the cache file as well. It reports that the cache
  file holds no entry, or that no cache file exists.

- **The remote lookup is opt-in at the client** (#57). Round 117. Through version 0.6.0
  `JA4DBClient.lookup` sent every fingerprint the bundled mapping file held no entry for
  to `https://ja4db.com`, and no caller asked for that. A fingerprint describes traffic
  the operator observed, so each request told a third party what the operator watched.
  `JA4DBClient()` now performs no network request. `JA4DBClient(allow_remote=True)`
  permits one request per miss, and it is the only way to reach the service.
  `ja4plus --lookup analyze` and `ja4plus.ja4db.lookup` both hold the new default, so
  the command-line program makes no network request. #58 adds the command-line option
  that permits the remote lookup. The remote lookup waits 5 seconds at most, and
  version 1.0.0 is the first release that may make the interval configurable. A request
  that fails returns None and raises nothing. The lookup service publishes no versioned
  API document, so the client accepts one shape: an object that carries a non-empty
  `application` string. Version 0.6.0 read an object without that field as the
  application `Unknown`, and the client now reads it as a miss. `allow_remote` is the
  first parameter of the constructor, where `cache_size` was, so `JA4DBClient(100)` now
  raises `TypeError`. Write `JA4DBClient(cache_size=100)` instead. The client also
  escapes the fingerprint it puts in the request path, so a string that carries `/` or
  `?` names no other path on the lookup service.

- **The command-line program separates results from diagnostics and gains `--output`**
  (#52). Round 95. The program writes results to standard output and every diagnostic
  to standard error, so a pipe that reads standard output reads results alone. The
  progress line of `db update` moves to standard error. `--output FILE` writes the
  results to a file and leaves standard output empty. The program refuses to overwrite a
  file that exists and exits with the status 1, and `--force` overwrites it. Without
  `--force` the program creates the file, so it writes through no symbolic link and it
  loses no file to a second writer. A reader
  that closes the pipe early, such as `head -1`, ends the run with no traceback and no
  shutdown message. Every option now runs before the subcommand name and after it, so
  `ja4plus analyze capture.pcap --format csv` does what
  `ja4plus --format csv analyze capture.pcap` does. A capture that produces no
  fingerprint writes one line to standard error in the `table` format, and the `json`
  and `csv` formats keep the output the schema promises.

- **The command-line program runs on `Processor` and reports a fingerprinter error**
  (#51). Round 94. The program built its own dictionary of fingerprinters and ran its
  own per-packet loop in `analyze` and in `live`. Both loops caught every error with
  `except Exception` and continued without a word. The program now builds one
  `Processor`, so it gets the connection eviction of Epic 3 and the errors of Epic 4. A
  method that fails to read a packet writes one line to standard error that names the
  method, and the run continues. The program keeps no exception, because an exception it
  kept would hold the error chain of every packet it read. `--types` now selects which
  methods the program reports rather than which methods it builds, so the program evicts
  the connections of a method you filtered out and it reports that method's errors. The
  reported order is still the order you wrote in `--types`, and a name you write twice
  keeps its first position. No fingerprint value moved:
  the program writes the same 863 output lines over the 43 committed captures, byte for
  byte,
  and the conformance suite reports the same 1531 passed, 143 skipped and 135 xfailed.
  The unit suite rises from 1801 passed to 1814 passed, which is the 13 cases the change
  adds.

- **The command-line program writes the addresses and the ports as separate fields**
  (#49). Round 96. The `json` and the `csv` formats replace the composite `source`
  field of version 0.6.0 with `src_ip`, `src_port`, `dst_ip` and `dst_port`, so a
  downstream tool parses no composite string. The CSV header is now fixed at
  `schema_version,timestamp,type,fingerprint,raw,raw_original_order,src_ip,src_port,dst_ip,dst_port,identified_as`,
  and it no longer changes with `--lookup`. Every field is present in every output line:
  a field with no value is `null` in the `json` format and empty in the `csv` format.
  `identified_as` is therefore present without `--lookup`, where version 0.6.0 omitted
  it. Each output line also carries the packet `timestamp` in RFC 3339 form. New module
  `ja4plus/output.py` holds one writer per format. #50 documents the schema and its
  version.

- **`Processor.process_packet` returns a list of `FingerprintResult`** (#45). Round 90.
  The method returned a list of dictionaries through version 0.6.0. A caller who reads
  `result["fingerprint"]` keeps working for one major version, and item access emits a
  `DeprecationWarning` that names the attribute form. Read `result.fingerprint` instead.
  The results follow the fixed method order `ja4`, `ja4s`, `ja4h`, `ja4t`, `ja4ts`,
  `ja4l`, `ja4x`, `ja4ssh`, `ja4d`, `ja4d6`, and that order is part of the interface.
  `Processor.close_open_windows` still returns a list of dictionaries, because a window
  carries a connection key and no `FingerprintResult` field holds one. The processor
  reads no packet timestamp, so `timestamp` holds `None`. No fingerprint value moved:
  the conformance suite reports the same 1477 passed, 143 skipped and 137 xfailed.
  `docs/specs/features/04-typed-api.md` states FR-typed-api-3.

### Added

- **`ja4plus watch` stops on an interface that carries no traffic** (#320). Round 105.
  A monitor on a quiet interface exits within one second of `SIGINT` or of `SIGTERM`.
  `scapy` applies the `stop_filter` argument of `sniff` to a packet and to nothing else,
  and its capture loop waits in `select` without an end, so the monitor read the stop
  flag when the next packet arrived and not when the signal arrived. An operator who ran
  `systemctl stop` on such a monitor waited for the service timeout, and the host then
  sent `SIGKILL`, which skips the flush. The command now opens the capture socket itself
  and calls `sniff` with `opened_socket` and a timeout of 0.25 seconds, in a loop, and it
  reads the stop flag after each call. The socket stays open across the calls, so the
  monitor loses no packet that arrives between two of them. `--bpf` still applies, and
  `libpcap` now compiles the expression when the socket opens. The command still starts
  no thread other than the one `--stats-interval` starts.

- **`ja4plus watch` applies a capture filter and reads the capture failure** (#56). Round
  104. `--bpf FILTER` passes a Berkeley Packet Filter expression to the capture layer,
  which drops every packet the filter rejects. The command reads no user identity. It
  attempts the capture and reads the failure, so a Linux host that grants `CAP_NET_RAW`
  without granting the user identity zero runs the monitor. Version 0.6.0 read
  `os.geteuid() != 0`, which refused that operator and raised `AttributeError` on
  Windows, where `os.geteuid` is absent. The command now names `CAP_NET_RAW` and the
  `/dev/bpf*` devices for a refused privilege, lists every interface the host holds for
  an interface it does not hold, and repeats the filter error for an expression the
  capture layer refuses. Each of the three ends the run with the status 1. The command
  runs on Linux and on macOS, and it reports that Windows carries no monitor and ends
  the run with the status 1. `examples/monitoring_daemon.py` is removed, because
  `ja4plus watch` is the supported monitor and `docs/usage.md` documents it.

- **`ja4plus watch` reports statistics on exit and on a schedule** (#55). Round 103. The
  monitor writes one statistics line when it exits, and `--stats-interval SECONDS` adds
  a line for each interval that passes. Every line goes to standard error, so a pipe
  that reads standard output reads fingerprints alone. The line reports the packet
  count, the fingerprint count, the connection count, the eviction count, the
  dropped-packet count and the uptime. `MonitorStats` holds the four counts under one
  lock, and the capture thread publishes the two table counts, so the statistics thread
  reads no state table. The statistics thread is the only thread the command starts, and
  the command starts it only when the operator passes `--stats-interval`. The thread
  ends with the capture, so a termination signal stops the monitor and the thread
  together. The `dropped` field reads `null`, because `scapy` 2.7.0 reports no drop
  count to a caller of `sniff`; #326 records the measurement and the work that reports a
  count. The fingerprint count holds the trailing JA4SSH window that a capture leaves
  open, which the command writes and #214 decided.

- **`ja4plus watch` stops on a termination signal and flushes its output** (#54). Round
  102. `SIGINT` and `SIGTERM` both stop the monitor, and both end the run with the
  status zero. The handler sets a flag and returns. It calls `sys.exit` never, because a
  signal arrives at any point, including the point where the output holds half a line.
  `scapy` reads the flag through the `stop_filter` argument of `sniff`, and it applies
  that filter after it reports a packet, so the monitor finishes the line it writes. The
  command then flushes the output and exits, so the output file holds every fingerprint
  the monitor reported. The command flushed the output only when it wrote a result, so a
  monitor that produced no fingerprint left its header in the buffer. `scapy` applies the
  filter on packet arrival alone, so an interface that carries no traffic reached that
  filter never; the entry for #320 records the loop that repairs it.

- **`ja4plus watch <interface>` reads an interface and bounds its connection table**
  (#53). Round 101. `ja4plus live` stays as an alias of it, so a version 0.6.0 script
  keeps working. The command owns the connection table, and that table holds a maximum
  entry count and a maximum age. `--max-connections COUNT` sets the entry count, and it
  defaults to 10000. `--connection-timeout SECONDS` sets the age, and it defaults to
  300. When the table is full, the monitor evicts the least recently used connection.
  When a connection sends no packet for the stated age of capture time, the monitor
  evicts it too. Each eviction calls `Processor.cleanup_connection`, so it drops the
  entry of the connection table and the per-connection state of all ten methods
  together. Version 0.6.0 called `cleanup_connection` never, so its live capture held
  the state of every connection it ever read and a monitor on a busy interface grew
  until the host stopped it. Eviction runs on packet arrival, and the command starts no
  thread for it. One million packets across 50000 connections leave the monitor holding
  10000 connections and 7.20 MiB.

- **`Processor.process_packet_with_method_errors` names the method that raised** (#51).
  Round 94. It returns the same results as `process_packet_with_errors`, and one pair
  of the method name and the exception for each method that raised. An exception names
  no method, so `process_packet_with_errors` alone cannot tell a caller which method
  failed. Every returned exception still carries no traceback, for the reason #45
  records. `process_packet_with_errors` keeps its signature and drops the name.

- **The output schema carries a version, and `docs/output-schema.md` records it** (#50).
  Round 96. The new page states the schema version, the eleven fields, the raw form
  each of the ten methods writes, and the rule that raises the version. **The rule is a
  check and not prose alone.** `SCHEMA_HISTORY` in `tests/test_output_schema.py` freezes
  the column list of each released version, and `TheSchemaVersionRule` fails when a
  released column moves, changes name or goes away while `SCHEMA_VERSION` stays the
  same. A new column appends to the end of the row and raises no version.
  `TheSchemaDocument` parses the page and compares its field table against the written
  CSV header and the written JSON object, so the page and the code cannot drift apart.
  Two further cases read the value of each field, because a swap of two values changes
  the meaning of both fields and moves no name. **Ten mutations each make the file
  fail**, measured on 2026-08-08 against a baseline of 41 passed: a swap of two CSV
  columns fails 7 cases, an appended column fails 4, a dropped JSON field fails 5, a
  raise of `SCHEMA_VERSION` with no history entry fails 6, a renamed column in the page
  alone fails 3, a changed stability promise fails 1, a deleted rule sentence fails 1, a
  swap of two JSON values fails 1, a swap of two CSV values fails 2, and a write of
  `src_port` into `dst_port` fails 2. The appended column is the case that proves the
  rule: it fails the page checks, because a new field must be documented, and it leaves
  the version checks green, because a new field raises no version.
  **The `json` and `csv` formats carry the stability promise, and the `table` format
  carries none**, which the page states and a check reads back. The page records that
  `ja4`, `ja4s`, `ja4h` and `ja4x` write a raw form and the other six methods write
  `null`; `ja4x` now writes `JA4X_r`, which #267 added.

- **The package ships the `py.typed` marker and declares `__all__`** (#47). Round 90.
  The new file `ja4plus/py.typed` follows PEP 561, and `pyproject.toml` ships it as
  package data. A caller who runs `mypy --strict` against their own code now resolves
  the annotations of `ja4plus`: `unzip -l dist/*.whl` lists `ja4plus/py.typed`, and a
  consumer installed from that wheel reads `result.fingerprint` as `str`.
  **`ja4plus.__all__` names the 25 promised names**, and version 1.0.0 keeps each one
  until version 2.0.0. A name absent from `__all__` is not promised. The list holds the
  typed result, the processor, the ten fingerprinter classes, the ten one-shot
  functions, the two certificate helpers and `__version__`. `bind_loopback_ipv6`,
  `register_tunnel_dissectors`, `__author__` and `__license__` stay out: the package
  calls the first two at import time, and the last two describe the project and not the
  interface.
  **`ProcessorStats` is public at `ja4plus.processor.ProcessorStats`**, because
  `Processor.stats` returns `dict[str, ProcessorStats]`; the class moves nowhere.
  `docs/specs/features/04-typed-api.md` states FR-typed-api-9, FR-typed-api-10,
  FR-typed-api-12 and FR-typed-api-13.

- **`Processor.process_packet_with_errors` returns the results and the errors** (#45).
  Round 90. `process_packet` logs a fingerprinter error at DEBUG and returns the
  results alone, so a caller could not tell a packet that produces no fingerprint from a
  packet that failed a parse. The new method returns both lists, and one method that
  raises poisons no other method. The Go port returns the pair from one call, and parity
  rule 2 keeps it. **Every returned exception carries no traceback.** A traceback holds
  the frame of every call it passed. Those frames hold the packet. A monitor that keeps
  the errors of every packet would therefore hold every packet it read. The type, the
  message and the error chain stay. `docs/specs/features/04-typed-api.md` states
  FR-typed-api-4. `CLAUDE.md` states the packet rule.

- **`FingerprintResult` is the typed result of the public interface** (#44). The new
  module `ja4plus/types.py` holds a frozen dataclass with nine fields, and `ja4plus`
  exports the name. The field names are the snake-case form of the `FingerprintResult`
  struct of the Go port, under parity rule 2, so the field that names the method is
  `type` and not `method`. A result reads by field name as well as by attribute, so
  code written against the dictionary of version 0.6.0 keeps working for one major
  version. **Item access emits a `DeprecationWarning` that names the attribute form.**
  The item access covers reading only, and a result supports no item assignment.
  #45 makes `Processor.process_packet` return these results. No fingerprint value moved. `docs/specs/features/04-typed-api.md` states
  FR-typed-api-1, FR-typed-api-2, FR-typed-api-5 and FR-typed-api-6.

- **JA4SSH emits the window a connection holds open when the capture ends**
  (#214). Every fingerprinter and the processor now carry `close_open_windows()`.
  Call it when the packet source ends. `ja4plus analyze` calls it after the file
  reader, and `ja4plus live` calls it after the capture stops. JA4SSH is the only
  method that holds a window, so every other method returns an empty list. A
  connection that sends no FIN+ACK packet held its last window open, and no rule
  emitted it. `ssh2.pcapng` carries 452 TCP packets on port 22 and no FIN+ACK
  packet, so it now produces a second value, `c36s52_c42s76_c51s2`, which the
  FoxIO Rust snapshot and the FoxIO Zeek baseline both hold. Five other captures
  gain one trailing value each: `ssh.pcapng`, `ssh-scp-1050.pcap`,
  `ssh2-malformed.pcap`, `ssh2-moloch-crash.pcap` and `tcpdump-geneve.pcap`. No
  value of another method moved. **This is a behaviour change for a caller that
  reads JA4SSH.** A window that holds no SSH packet still emits nothing, so the
  value `c0s0` that #97 declines does not return. `docs/specs/foxio/JA4SSH.md`
  R11 records that the specification states no rule here, and the user decided it
  on 2026-08-08.

- **JA4H computes its raw form** (#131). FoxIO publishes one raw key for JA4H,
  `JA4H_ro`, and `ja4plus` computed none, so 89 reference values reached no
  comparison. Every JA4H result now carries `raw_original_order`, and the
  fingerprinter carries `last_raw_original_order`, so the processor and the
  command-line program report the value the way they report `JA4_ro`. The form is
  `<part a>_<header names>_<cookie names>_<cookie pairs>`, and every list holds the
  wire order. A request that carries no cookie ends after the header names and one
  underscore. 79 of the 89 values now match. The other ten sit on a stream whose
  hashed JA4H value fails too, and #129 and #35 own them. No hashed fingerprint
  changed.

### Fixed

- **The two handlers of the X.509 byte reader name the errors they expect** (#316).
  Round 100. `extract_certificate_from_bytes` wrote `except Exception` twice, once
  around the ASN.1 parse and once around the whole function body. #294 narrowed
  neither, because it targeted the `(ValueError, TypeError, Exception)` form. The inner
  list now names `ValueError` and `InvalidVersion`. The `cryptography` documentation
  states `ValueError` alone, and a measurement of malformed candidates raised
  `InvalidVersion` as well, which inherits `Exception` and not `ValueError`. The outer
  list names `TypeError`, which `len()` raises for input that is no sequence. **The
  reader still returns nothing and raises nothing for hostile input**: 13680 calls over
  empty, truncated, textual, damaged and random data raised no error. **A defect of
  this project now reaches a reader**, where the wide catch returned nothing. **No
  fingerprint moves**: the conformance suite reports 1531 passed, 143 skipped and 135
  xfailed before the change and after it. `tests/test_x509_certificate_reader.py` holds
  16 cases, and one of the 12 new cases failed against the base.

- **`extract_certificate_info` reads the module `x509`** (#309). Round 98.
  `x509_utils.py:262` and `x509_utils.py:263` imported `x509` and `default_backend`
  inside one branch, which made both names locals of the whole function. The parse at
  `x509_utils.py:285` therefore raised `UnboundLocalError` for every packet whose
  payload carried a certificate the reader found, and the wide handler below it returned
  nothing. The module imports both names already, so the branch-local import bought
  nothing, and this release removes it. **No caller inside `ja4plus/` calls the
  function**, so no fingerprint moves: the conformance suite reports 1531 passed, 143
  skipped and 135 xfailed before the change and after it.
  `tests/test_x509_certificate_info.py` holds three cases, and one of them failed
  against the base.

- **The three X.509 handlers name the errors they expect** (#294). Round 97.
  `ja4x.py:460`, `ja4x.py:490` and `x509_utils.py:267` each wrote
  `except (ValueError, TypeError, Exception) as e:`. `Exception` is a superclass of the
  other two names, so each handler caught every error while it read as a narrow catch.
  `CLAUDE.md` states that a fingerprinter catches the parse errors it expects and catches
  no bare `Exception`. The three lists now name the errors the `cryptography`
  documentation states for the calls inside them: `ValueError` for
  `load_der_x509_certificate`, `DuplicateExtension` and `UnsupportedGeneralNameType` for
  `Certificate.extensions`, and `InvalidVersion` for `Certificate.version`.
  `read_certificate` keeps `TypeError`, because `bytes()` raises it for input that is no
  byte string. **A defect of this project now reaches a reader**, where the wide catch
  logged it and returned nothing. **No fingerprint moves**: the conformance suite reports
  1531 passed, 143 skipped and 135 xfailed before the change and after it.
  `tests/test_ja4x_named_exceptions.py` holds 18 cases, and three of them failed against
  the base.

- **JA4 and JA4S write `s2` for the SSL 2.0 version value `0x0002`** (#227).
  `ja4.py:127`, `ja4.py:250` and `ja4s.py:393` wrote `s2` for `0x0200`, which is the
  value FoxIO retracted. `technical_details/JA4.md:65` at the pinned commit states
  `0x0002 = SSL 2.0 = “s2”`, and FoxIO commit `3e02a27`, dated 2024-08-23, is titled
  `Fix SSL version fields: SSL 2.0 is 0x0002, SSL 1.0 never existed`. The three sites
  now hold `0x0002`, and `0x0200` reaches the `00` fallback that the same specification
  line states. The dissector table `ssl_versions[]` and the `TLS_MAPPER` of the FoxIO
  Python reference both hold `0x0002` and neither holds `0x0200`, so the repair adds no
  alias. `ja4plus` held no `0x0100` row, so the SSL 1.0 half of the correction needed
  nothing. **No fingerprint of the vector set moves**: no capture under
  `tests/foxio_vectors/` carries an SSL 2.0 hello, the 38 captures produce 1494 values
  before and 1494 after, and zero values differ. Two parser paths present the value —
  the legacy version field and the `supported_versions` extension — and the SSL 2.0
  record format reaches none, because `parse_tls_handshake` reads a TLS record header.
  `tests/test_ja4_ssl2_version.py` holds the measurements, and #221 found the defect.

- **The QUIC CRYPTO fragment buffer of JA4 holds a limit** (#122).
  `reassemble_crypto_fragments` allocated a buffer that reached the highest fragment
  offset, and RFC 9000 Section 16 lets a CRYPTO frame offset reach
  4611686018427387903. A client Initial packet derives its keys from the connection
  ID the same packet carries in cleartext, so one UDP datagram from a sender who
  holds no connection reached the allocation. One fragment of one byte at offset
  `2**28` allocated 256 MiB, and offset `2**40` names 1024 GiB. The reader now drops
  a fragment that ends past `MAXIMUM_CRYPTO_BUFFER_BYTES`, which is 16384 and comes
  from the RFC 8446 Section 5.1 cap on a TLS record plaintext. The JA4 client path
  collects through `collect_crypto_fragments`, which #102 already shipped, so the
  per-connection list is bounded too. The fragment table of `JA4Fingerprinter` gains
  a maximum entry count of 1000 connections and a maximum age of 30 seconds, which
  the packet clock measures. No fingerprint changed.

- **JA4S tells a QUIC server Initial packet from a client one** (#118). `ja4plus`
  read every QUIC Initial packet as a client Initial packet, because the two carry
  the same long-header packet type. It stored the connection ID of the server packet
  under the reverse connection key and returned, so it never read the ServerHello.
  A server Initial packet names the client with the connection ID the client chose
  as its source, so the stored value was empty. JA4S now reads the port to tell the
  two apart, as JA4L does, and a server Initial packet replaces no stored client
  connection ID. `chrome-cloudflare-quic-with-secrets.pcapng` stream 50280 now
  reports `q130200_1301_234ea6891581`, and `ssh2.pcapng` and `tls3.pcapng` report a
  JA4S value on eight more QUIC streams. No JA4S value on any other stream changed.
  The FoxIO reference reads no QUIC handshake in the committed vectors, so it holds
  no value for those nine streams. It holds no JA4 value for the same nine streams,
  and #13 already owns that divergence for JA4. The register rises from 67 entries
  to 70.

- **BREAKING — the JA4S raw form holds the extensions in wire order** (#108). The
  `raw` key of a JA4S result sorted the extensions into numeric order. The FoxIO
  `JA4S_r` value holds them in the order the ServerHello carries them. A
  caller who stored the `raw` value of a JA4S result before this release gets a
  different string now. The old value matched 49 of the 84 `JA4S_r` values the
  committed vectors hold. FoxIO publishes `JA4S_r` and no `JA4S_ro`, because JA4S
  sorts no list. Both `raw` and `raw_original_order` now hold one value.
  `badcurveball.pcap` reports `t1205h1_c02b_0000,ff01,000b,0023,0010` where it
  reported `t1205h1_c02b_0000,000b,0010,0023,ff01`. The JA4S fingerprint is
  unchanged, because it already hashed the extensions in wire order. JA4 is
  unchanged: `JA4_r` sorts the ciphers and the extensions, and `JA4_ro` holds
  the wire order. `docs/implementation_notes.md` records the sort rule of each
  method and the evidence for it.

- **BREAKING — the JA4L QUIC server point reads the Initial packet that completes
  the ServerHello** (#102). `ja4plus` read the first server Initial packet, and the
  reference reads the Initial packet whose TLS handshake type is `2`. A server sends
  an Initial packet that holds an ACK frame first, so the two points differ. The
  cause was one line: `decrypt_initial_payload` read the ciphertext to the end of the
  UDP datagram, and the AEAD tag of an Initial packet covers only the bytes the
  Length field names. Every server Initial packet therefore failed the tag.
  `ja4plus/utils/quic_utils.py` gains four functions:

  - `_initial_packet_end` bounds the ciphertext by the Length field.
  - `decrypt_quic_server_initial_crypto` returns the CRYPTO fragments of one server
    Initial packet.
  - `server_hello_is_complete` reports whether the collected fragments hold a whole
    ServerHello.
  - `collect_crypto_fragments` stops a buffer at 16384 bytes. RFC 9000 Section 16
    lets a CRYPTO frame offset reach 4611686018427387903, and a reassembly allocates
    a buffer that reaches the highest offset.

  A QUIC connection whose server Initial packets do not decrypt now emits no
  `JA4L-S` value, as the reference does.
  `chrome-cloudflare-quic-with-secrets.pcapng` stream
  50280 now reports `10990_56` where it reported `9285_56`, and `tls3.pcapng` stream
  61884 reports `3583_57` where it reported `3051_57`. The register falls from 73
  entries to 71. No other vector changed.

- **BREAKING — JA4SSH counts an SSH message, not a TCP segment** (#98). `ja4plus`
  counted one SSH packet for every TCP segment that carried a payload. The FoxIO
  reference counts the packets `tshark` labels `ssh`, and `tshark` labels only the
  segment that completes an SSH message. The two counts therefore differed by one
  packet for each SSH message that spans two segments, and every window boundary
  after such a message moved. `ja4plus/utils/ssh_utils.py` gains
  `SSHMessageTracker`, which follows the message boundary of one direction while
  the direction sends plaintext. `ssh-r.pcap` stream 1 now reports `c6s5` where it
  reported `c7s5`, and all five windows of `ssh-r.pcap` stream 2 now hold the
  reference packet counts. `ssh.pcapng`, `ssh-scp-1050.pcap` and `ssh2.pcapng` are
  unchanged.

- **BREAKING — JA4L reports the one-way latency and the measurement point the
  FoxIO vectors hold** (#88). The fingerprinter reported the whole round-trip
  time, and it measured the client value to the bare ACK of the handshake. The
  FoxIO material states `One-way TCP latency in us`, and the vectors hold half of
  the measured time. The client value now measures to the last packet that
  carries the relative sequence number 1 and the relative acknowledgement number
  1. One connection now carries one `JA4L-C` value. The QUIC form now reads the
  Initial packets and the Handshake packets on port 443. A UDP flow that carries
  no QUIC long header gives no value. `ja4plus` also imports the scapy
  Geneve, VXLAN and ERSPAN dissectors, so a mirrored capture reads its inner TCP
  layer. Every JA4L value a caller stored before this release differs from the
  value this release emits. 108 of the 114 registered JA4L value deviations
  now conform, and #101 and #102 own the six that remain.

- **BREAKING — JA4SSH counts a bare ACK the way FoxIO counts one** (#92). A bare
  ACK carries the ACK flag alone and no payload. `ja4plus` read the ACK flag
  alone, so it counted a SYN+ACK, a FIN+ACK and a RST+ACK as bare ACKs. It also
  created its state table entry on the first SSH packet, so it dropped the ACK
  that completes the TCP handshake. The two ACK counts of a JA4SSH fingerprint
  therefore change on any connection that carries a bare ACK. `ssh-r.pcap`,
  `ssh-scp-1050.pcap` and `ssh2.pcapng` now equal the reference on their first
  window. `ssh.pcapng` holds no bare ACK, and it stays at `c36s36_c76s124_c0s0`.

- **JA4SSH emits the window a connection holds open when it closes** (#92). A
  connection that carries fewer than 200 SSH packets produced no fingerprint at
  all, and a connection that closed part way through a window lost those packets.
  `ja4plus` now emits that window on a packet that carries the FIN flag and the ACK
  flag, which is the rule `python/ja4.py` states above `finalize_ja4ssh`. An empty
  window emits nothing. `ssh-r.pcap` now produces the occurrence keys the reference
  holds on all three of its streams.

### Divergence from the FoxIO reference

- **JA4SSH declines three results of the reference** (#96, #97, #105). Each one
  describes the capture and not the connection, so it cannot be compared against
  the output of another tool. The reference reads its mode field from the packet
  lengths of every connection in the capture, because `dict(ja4sh_stats)` shares
  one payload list (#96). It writes an extra occurrence from a window of zero SSH
  packets whenever a bare ACK follows a window boundary (#97). It emits no trailing
  window for the connection it holds at stream index 0, because `finalize_ja4ssh`
  guards with `if stream:` (#105). `ja4plus` reads the window alone, emits a value
  only for a window that holds SSH packets, and emits the trailing window for every
  connection that closes. `docs/implementation_notes.md` holds the measurement.

- **A loopback capture that carries IPv6 now reads the same way on every host**
  (#94). A capture whose link type is `DLT_NULL` starts each frame with the
  address family value of the host that captured it. That value is 24 on NetBSD
  and OpenBSD, 28 on FreeBSD, and 30 on Darwin. scapy binds one value,
  `socket.AF_INET6`, which is 10 on Linux, and no capture holds 10. `ipv6.pcapng`,
  `tls-alpn-h2.pcap` and `http-empty-useragent.pcap` therefore produced
  fingerprints on macOS and none on Linux. `ja4plus` binds all three BSD values
  when a caller imports it, and the conformance suite now reports the same counts
  on both hosts.

### Changed

- **BREAKING — JA4SSH emits one fingerprint for every 200 SSH packets** (#28).
  The window triggered at `min(packet_count, 10)`, and a complete key exchange
  also triggered it. A caller who relies on a fingerprint at 10 packets gets no
  fingerprint now. FoxIO states the interval verbatim in
  `technical_details/JA4SSH.png`: `(runs every 200 SSH packets by default)`. The
  constructor argument `packet_count` sets the window, and it defaults to 200. A
  bare ACK is not an SSH packet, and it does not advance the window. `ssh.pcapng`
  now produces exactly one JA4SSH fingerprint, `c36s36_c76s124_c0s0`, which
  equals the reference.

### Removed

- **BREAKING — the `ja4plus.collector` module leaves the package** (#191). Round 71.
  **This entry is the record that was missing.** #191 removed `ja4plus/collector.py` on
  2026-08-08, and round 71 of `docs/specs/spec.md` recorded it. This file named the module
  nowhere, so a reader who works from the Changelog alone met no removal. #65 found the
  gap while it wrote `docs/migration-0.6-to-1.0.md`, and #395 records it here. **No new
  round records the removal**, because round 71 already records it, and a second round
  would give one change two citation targets. `import ja4plus.collector` raises
  `ModuleNotFoundError`. The module held module-level state that grew without a bound, and
  it carried its own removal notice for version 0.4.0. Use `Processor` instead.
  `tests/test_breaking_change_record.py` reads the 25 modules of version 0.6.0 against the
  package, so a later removal that no round records fails a case.

- **Four X.509 helpers leave `ja4plus/utils/x509_utils.py`** (#314). Round 99. The
  user decided on 2026-08-08 that `extract_certificate_info` leaves the package before
  version 1.0.0, together with the sibling helpers no caller uses. The four are
  `extract_certificate_info`, `get_certificate_issuer`, `get_certificate_subject` and
  `get_name_attribute`. `__all__` named none of the four, and a grep of `ja4plus/`,
  `tests/`, `examples/` and `docs/` found no caller for any of them. `__all__` still
  names 25 entries. `docs/api_reference.md` documented `extract_certificate_info` alone
  of the four, and that row is gone. **Two plain `except Exception` handlers leave with
  the function**, which #294 narrowed neither, because each wrote the plain form rather
  than the deceptive form. **No fingerprint moves**: the conformance suite reports 1531
  passed, 143 skipped and 135 xfailed before the change and after it.
  `tests/test_x509_certificate_info.py` is now
  `tests/test_x509_certificate_reader.py`, because it measures
  `extract_certificate_from_bytes`, the reader that stays.

- **The private helper `_src_is_client` leaves `ja4plus/fingerprinters/ja4l.py`**
  (#119). The helper read the outer address of a packet with `get_ip_layer`, and
  it compared that address against the address the connection key holds. #101
  made the JA4L connection key hold the inner address pair, so the two addresses
  are never equal for a tunnelled packet. No caller reads the helper, so no
  fingerprint changes. `FR-correctness-audit-11` asks for the removal.

## [0.6.0] - 2026-05

Major spec-compliance update against the May 2026 FoxIO JA4+ spec
(PRs #267, #270, #277, #281, #288), and a parity pass against the Go
reference implementation.

### Added

- **JA4D6** (`ja4plus.JA4D6Fingerprinter` / `generate_ja4d6`): DHCPv6
  fingerprinting (10th JA4+ method). Format mirrors JA4D with DHCPv6
  semantics — DUID size from option 1, IATA presence flag, Client FQDN
  flag, all option types in presence order including nested options
  inside IA_NA / IA_TA / IA_PD / IA Address / IA Prefix.
- **JA4D** is now a public package export
  (`from ja4plus import JA4DFingerprinter, generate_ja4d`).
- **`Processor`** aggregator class (`ja4plus.Processor`) — runs every
  JA4+ fingerprinter on each packet and returns a list of result dicts.
  Provides `process_packet`, `reset`, `cleanup_connection`,
  `get_shard_key` (sorted 5-tuple, direction-independent).
- **JA4 / JA4S raw exposure**: every result entry on these fingerprinters
  now includes `raw` and `raw_original_order` keys, plus
  `last_raw` / `last_raw_original_order` instance attributes for the most
  recent successful parse. JSON CLI output emits these fields.
- **Multi-packet QUIC CRYPTO reassembly**: large ClientHellos that span
  multiple Initial datagrams (sharing a DCID) are now reassembled. New
  helpers `decrypt_quic_initial_crypto`, `parse_crypto_frames`,
  `reassemble_crypto_fragments`, `client_hello_from_crypto_fragments` in
  `ja4plus.utils.quic_utils`. The CRYPTO frame parser now skips ACK
  frames (0x02/0x03) instead of bailing on them.
- **X.509 module helpers**: `compute_ja4x_from_pem(bytes)` and
  `compute_ja4x_from_der(bytes)` mirroring Go's
  `ComputeJA4XFromPEM` / `ComputeJA4XFromDER`.
- CLI `--types` accepts `ja4d` and `ja4d6`.

### Fixed

- **JA4 ALPN non-alphanumeric** (PR #277): when the first or last byte
  of the first ALPN value is not ASCII alphanumeric, the JA4 ALPN
  component is now the first/last character of the lowercase HEX of the
  full first ALPN value. Previously ja4plus dropped non-ASCII bytes via
  `decode('ascii', errors='ignore')` and emitted `"99"` on the first
  byte being non-ASCII. Raw ALPN bytes are now preserved on
  `tls_info["alpn_raw"]`.
- **JA4H HTTP/2 + HTTP/3 version codes** (PR #288): `HTTP/2` now maps to
  `"20"` and `HTTP/3` to `"30"` in the JA4H part-A version code (not
  `"2"` / `"3"`). HTTP/1.0 / HTTP/1.1 unchanged.
- **JA4H cookie-VALUES sort by NAME only** (PR #288): the cookie-values
  hash component now sorts pairs explicitly by cookie name; previously
  relied on tuple-sort tie-breaking.
- **JA4SSH deterministic mode tiebreak** (PR #281): when multiple packet
  sizes tie for the highest frequency, the LOWEST value wins. Previously
  used `Counter.most_common(1)[0][0]`, whose result could vary based on
  insertion order.
- **JA4L UDP/QUIC server-first orderings**: the QUIC timing path no
  longer requires the connection's lexicographic direction to be
  `forward`. The first packet on the flow defines the client; subsequent
  packets are routed by comparing endpoints to that anchor.
- **JA4D skip set** matches the spec exactly: `{0, 53, 50, 81}`. The
  End marker (255) is handled by the parse loop and never recorded.

### Changed

- Bumped version to **0.6.0**.
- README updated to reflect 10 JA4+ methods and new APIs.

### Internal

- Per-DCID QUIC fragment buffer + reverse map for cleanup.
- New `ja4plus.utils.quic_utils._parse_alpn_with_bytes` returns both
  decoded strings and raw bytes for ALPN.
