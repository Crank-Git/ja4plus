# The FoxIO specification material

FoxIO publishes JA4+ at `https://github.com/FoxIO-LLC/ja4`. The `technical_details/`
directory holds the published form of every method. This page records what that
directory holds. It also states the procedure that every transcription under
`docs/specs/foxio/` follows.

| Item | Value |
|---|---|
| Source | `https://github.com/FoxIO-LLC/ja4/tree/main/technical_details` |
| Pinned commit | `aaf2113031b76e98642355b69bf83799c3e6b9af` |
| Retrieval date | 2026-12-01 |
| Frozen record of the deleted code | `16b96d95c220762cf658f67d678cda2aac95c81e` |

Verified against: https://github.com/FoxIO-LLC/ja4/tree/aaf2113031b76e98642355b69bf83799c3e6b9af/technical_details (retrieved 2026-12-01, commit `aaf2113031b76e98642355b69bf83799c3e6b9af`)

## The order of authority

**FoxIO commit `a9fcfd21` deleted `python/` and `rust/` on 2026-11-17.** The pin
`aaf2113` holds two implementations: the Wireshark dissector and the Zeek package. The
maintainer ruled on 2026-11-30 to adopt this order, and #814 records the ruling.

1. The FoxIO specification text in `technical_details/` decides first.
2. The Wireshark dissector, `wireshark/source/packet-ja4.c`, decides where the text states
   nothing. Its expected files are `wireshark/test/testdata/<capture>.json`.
3. The Zeek package is the second reading. It decides where the dissector reports no
   value.

**If the dissector and the Zeek package disagree, record both readings.**
`.claude/rules/conformance.md` states that procedure.

**The maintainer set a standing rule on 2026-12-01, and #814 records it.**

- Where the dissector and the Zeek package disagree, and the Zeek package agrees with the
  value `ja4plus` writes, `ja4plus` keeps its value. The register records the dissector
  value as a decline that cites the Zeek package.
- Every other disagreement goes to the maintainer. That covers a Zeek reading that agrees
  with the dissector, and a Zeek reading that agrees with neither.

**The maintainer ruled on 2026-12-01 how the conformance suite reads the reference.**
#814 records both parts.

1. The Zeek baselines decide the JA4 value. They are `zeek/testing/Baseline/tests.ja4-tls`,
   `tests.ja4-tls-grease` and `tests.ja4-dtls`, and `tests/foxio_vectors/zeek_baseline/`
   holds a copy of each one. Where no Zeek baseline holds a JA4 value, the frozen value
   of the pin `16b96d95` stays. The suite names each such case a record of the deleted
   code.
2. An adapter maps each dissector frame to its stream, so the dissector is the reference
   of JA4H, JA4S, JA4X, JA4L, JA4SSH, JA4T, JA4TS and JA4D. `tests/wireshark_reference.py`
   holds the adapter.

**No Zeek baseline names a connection or holds `ja4_r`, `ja4_o` or `ja4_ro`.** The suite
therefore compares a Zeek JA4 value as a count over the capture, and the frozen file
decides every raw JA4 form.

**The Python files and the Rust snapshots stay as a record of the pin `16b96d95`.**
`tests/foxio_vectors/*.json` and `tests/foxio_vectors/rust_expected/` hold them, and no
case reads either one as the reference of a method other than JA4.

## The rulings that cite the deleted code

**Read every citation of `python/` or `rust/` at the record pin `16b96d95`.** FoxIO
commit `a9fcfd21` deleted both directories, so such a citation states a fact about the
deleted code, and it stays true at that pin. A citation that corroborates a rule beside
the image or the dissector needs no change.

**A ruling that rests on the deleted code alone needs a new source or an open question.**
#814 read the rows of `### Divergence register` in `docs/specs/spec.md` that cite either
directory, and the rule `R9` of `docs/specs/foxio/JA4T.md`. The table states the result of
that read on 2026-12-01.

| Ruling | New source | Open question |
|---|---|---|
| `R9` of `JA4T.md`, the first SYN of a connection | `zeek/scripts/fingerprints/ja4t/main.zeek:87-88` | None. #829 ruled on 2026-12-01. |
| `#789`, the ALPN end byte | `technical_details/JA4.md:95-101` and `set_ja4s_alpn` of the dissector | None. #811 reversed #789 on 2026-11-30. |
| The JA4L protocol marker, #225 | The dissector writes `quic` as the third part, for example `264_64_quic` | None. |
| The JA4L comparison on a file that holds no JA4L key, #272 | The dissector publishes a JA4L value on all three captures | None. The ruling no longer applies, and #826 owns the three entries. |
| The 25 entries of #138 and #151 that rest on the FoxIO Rust snapshot | The snapshot of the record pin `16b96d95` | None. They stay decided as records, under part 1 of the ruling of 2026-12-01. |
| The zero sentinel of an empty list | The dissector writes `000000000000`, for example in `http1.pcapng.json` | None. |
| The empty option list and the zero fields of JA4T | The dissector writes `00`, for example `8192_2-1-3-1-1-8_1440_00` in `sshv1.pcap.json` | None. |
| The window a connection holds open at the end of a capture, #214 | `zeek/scripts/fingerprints/ja4ssh/main.zeek:98-103`, which calls `do_ja4ssh` from `connection_state_remove` | None. The maintainer ruled on 2026-12-01 that #214 stands, and the register declines the dissector reading. |
| The flag test that selects the SYN of a JA4T value, `Crank-Git/ja4plus-go#126` and #543 | The dissector at `aaf2113` masks the flags, as `ja4plus` does | None here. `Crank-Git/ja4plus-go#890` holds the question of the port. |
| The JA4L-S timing fork, #622 | `zeek/testing/Baseline/tests.ja4-conn-quic/output:2`, which holds `10990_56_q` | None. The maintainer ruled on 2026-12-01 that #622 stands, and the register declines the dissector value. |
| The JA4H method code | The dissector table of 43 methods, `wireshark/source/packet-ja4.c:1106-1151` and `:1157-1164` at `aaf2113` | None. The maintainer ruled on 2026-12-01 under `Crank-Git/ja4plus-go#906`, and #838 holds the change. |
| The JA4L points a QUIC connection holds at point D | `wireshark/source/packet-ja4.c:465-470` and `:1441-1460`, which keep each point once it is set | None. The dissector agrees with `ja4plus`. |
| The frame that emits a JA4H value, #607 | `wireshark/source/packet-ja4.c:1168` and `:1663`, which gate on the request line. The Zeek package emits at the end of the body, `zeek/scripts/fingerprints/ja4h/main.zeek:145-157`. | None. The maintainer ruled on 2026-12-01 that JA4H stays at the end of the request headers, and the register records the Zeek difference. |
| The QUIC packets of one datagram that JA4L reads, #613 | `wireshark/source/packet-ja4.c:1435`, which matches every `quic.long.packet_type` field | None. The maintainer reversed #613 on 2026-12-01, and #826 holds the change. |
| A QUIC JA4L server value without point D | `wireshark/source/packet-ja4.c:1459-1480` writes both values at point D alone, and `zeek/scripts/fingerprints/ja4l/main.zeek:222-234` writes the server value without it | None. The standing rule of 2026-12-01 applies, and the register records `tls-handshake.pcapng/JA4L-S` under #826. |
| The QUIC packet that fills JA4L point B | The dissector reads the first server Initial packet, `wireshark/source/packet-ja4.c:1445-1449`. The Zeek package reads the last one, `zeek/scripts/fingerprints/ja4l/main.zeek:222`. | None. The maintainer ruled on 2026-12-01 that `ja4plus` keeps its rule, and the register records the dissector value under #622 and #826. |

**#814 changed no fingerprinter.** A row with an open question keeps the behavior it
records until the maintainer rules on it.

**#830 read the last six rows against the dissector and the Zeek package at `aaf2113`.** It
changed no fingerprinter and moved no fingerprint value. No row keeps an open question.

## The inventory

Each hash below comes from `shasum -a 256`, run on 2026-08-08 against a checkout at the
earlier pin `27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8`. Each size is the exact byte count.

**#772 moved the pin to `16b96d95` and took the measurement again on 2026-09-30.** All
twelve hashes and all twelve byte counts hold at the new pin. The GitHub contents
interface reports the same blob for each of the twelve files at both commits. The new pin
adds `pcap/sigalg-grease.pcapng`, which `tests/foxio_vectors/` holds, and it changes no
file of `technical_details/`.

**#814 moved the pin to `aaf2113` and took the measurement again on 2026-12-01.** All
twelve hashes and all twelve byte counts hold at the new pin, so FoxIO changed no file of
`technical_details/` between the two pins.

| File | Bytes | SHA-256 | What it holds |
|---|---|---|---|
| `README.md` | 1567 | `f02d776f50c1b805c3c5ad0c6ed6bf33f6d51aeb2888b69f803eb7a35099b8e6` | The table of twelve methods, the nine image links, and the license note. Text |
| `JA4.md` | 9153 | `14a9623ad05d6f8b5ccbff2023dc6fce10ff012dc2d202b497e3bc029aa75c94` | The JA4 algorithm. Text |
| `JA4H.md` | 278 | `7c96d53af6f51f88bb90b0d6582e10c8b2984e449cfe32940cc51b44fd4eec96` | One sentence of purpose and one rule, the header count. Text |
| `JA4.png` | 61637 | `1bd63c14b3b96c2b70bfa8e85632450c9396af9a13e274489c0cb02f2a7e9615` | The JA4 diagram |
| `JA4D.png` | 50518 | `3d862024be16c0b4679179d5433e1dc823a4721ded5b8912de1876edc4895268` | The JA4D diagram |
| `JA4D6.png` | 45911 | `26b06ae218761e532d04687131b52c88f7293f9f6f81b4e9c97f81cd8a078ff9` | The JA4D6 diagram |
| `JA4H.png` | 82051 | `08592925d1371d64bf42eeed90506dddf30e4451ba062485ae437abe6c556b80` | The JA4H diagram |
| `JA4L.png` | 162323 | `04036284edfcf0d8e94f3ca6660b1ab688813df7bfb82b0f001b65d7daa07354` | The JA4L diagram |
| `JA4S.png` | 48611 | `a4d303c3c51c2862d86abd69d6dfe6d28a43e86556a91d2c1c8261fa4de15458` | The JA4S diagram |
| `JA4SSH.png` | 92290 | `98524e55021e9d0bc42efe35e6aa0fdf002df38e65311a34d34a1bcc45e78e8c` | The JA4SSH diagram |
| `JA4T.png` | 39410 | `1a76d4ac7645b794bdb7a29fd00d2eeaf46395af3f66c0b86b76a1f6dcef76f2` | The JA4T diagram |
| `JA4X.png` | 92247 | `71f3bd839ca7e228da8ee69dce69de870d5ee69f3e91534356bae1a48d7f322a` | The JA4X diagram |

Reproduce the measurement with one command, from the root of a checkout at the pinned
commit.

```bash
shasum -a 256 technical_details/*
```

## What the inventory states

1. **The directory holds twelve files: three text files and nine images.**
2. **One method of twelve holds a complete text specification, and that method is JA4.**
   `JA4H.md` is 278 bytes. It names the purpose of JA4H and states one rule, the two-digit
   header count that omits `Cookie` and `Referer`. It builds no fingerprint. Treat JA4H as
   an image method.
3. **Three methods hold no image: JA4LS, JA4TS and JA4TScan.** `technical_details/README.md`
   lists twelve methods and embeds nine images. **#196 found JA4TS inside `JA4T.png`, and
   #200 found no JA4LS inside `JA4L.png`.** JA4LS therefore reaches no image at all, and
   the reference implementations state every rule it follows.
4. **`JA4SSH.png` and `JA4X.png` report the same rounded size, 90.1K, and they are
   different files.** Their byte counts differ by 43 and their hashes differ. This note
   exists so that the next reader does not measure it again.

## The open question this page held, and its two answers

`JA4L.png` presumably carried the JA4LS form, and `JA4T.png` presumably carried the JA4TS
form. **The two halves have opposite answers, so read no image by the pattern of another.**

**#196 confirmed the JA4T half.** `JA4T.png` titles itself `JA4T/S: TCP Fingerprint`, so it
specifies JA4TS as well as JA4T. `docs/specs/foxio/JA4T.md` holds the transcription.

**#200 refuted the JA4L half.** `JA4L.png` titles itself
`JA4L: Light Distance/Location Fingerprint`, it labels its one example `JA4L=`, and it
states no server rule. **No image specifies JA4LS.** `docs/specs/foxio/JA4L.md` holds the
transcription and names the two sources that name JA4LS as a separate method.

## The transcriptions

| Method | Page | State |
|---|---|---|
| JA4 | `docs/specs/foxio/JA4.md` | Complete. #691. The page reads the image and the text specification, because JA4 is the one method that carries both. |
| JA4T and JA4TS | `docs/specs/foxio/JA4T.md` | Complete. #196 |
| JA4H | `docs/specs/foxio/JA4H.md` | Complete. #203 |
| JA4SSH | `docs/specs/foxio/JA4SSH.md` | Complete. #199 |
| JA4L | `docs/specs/foxio/JA4L.md` | Complete. #200. The page covers the client form, because the image specifies no server form. |
| JA4S | `docs/specs/foxio/JA4S.md` | Complete. #201. The method reaches more published reference values than any other, so the page measures where the earlier pages reasoned. |
| JA4D and JA4D6 | `docs/specs/foxio/JA4D.md` | Complete. #204. One page transcribes the two images |
| JA4X | `docs/specs/foxio/JA4X.md` | Complete. #202. The page also answers the tunnel question the register raises. |
| The seven deleted text files | `docs/specs/foxio/deleted-text-specifications.md` | Complete. #221. It transcribes no image and it reconciles the deleted prose |
| JA4TScan | `docs/specs/foxio/JA4TScan.md` | Complete. #775. The page reads `FoxIO-LLC/ja4tscan` at its own pinned commit, because JA4TScan holds no image. It measures each rule by compiling the cited lines. |

## A deleted text specification corroborates, and it never outranks the image

**FoxIO published a text specification for seven methods, and commit `b6f3ff4` deleted
all seven.** `technical_details/JA4.md` and `technical_details/JA4H.md` exist again at the
pinned commit. `JA4L.md`, `JA4S.md`, `JA4SSH.md`, `JA4T.md` and `JA4X.md` do not.

**JA4D and JA4D6 hold no deleted text file, because neither file has ever existed.** The
seven deleted names carry no `JA4D.md` and no `JA4D6.md`, and
`git log --all --diff-filter=ADR -- '*JA4D*'` reports one commit, `6239c08`, which adds
the two images and nothing else. **The two images are therefore the only FoxIO prose that
has ever specified the two methods**, and `docs/specs/foxio/JA4D.md` corroborates every
rule from implementations alone. #204 owns that reading.

A deleted file is FoxIO-authored, so it counts as one corroboration. **It is not the
pinned specification, so the image at the pinned commit outranks it.** Cite the path, the
commit that holds the file, and the blob SHA-1.

#199 read the deleted `JA4SSH.md`, and `docs/specs/foxio/JA4SSH.md` holds the provenance
table to follow. **#221 read the other six, and
`docs/specs/foxio/deleted-text-specifications.md` holds the whole reading.** That page
carries the provenance of all seven files, the byte count and the two hashes of each one,
and the reconciliation of each statement against the pinned material.

```bash
git log --oneline --diff-filter=D --name-only -- 'technical_details/*.md'
```

### How a deleted statement ranks

**Rank a statement, and not a file.** #221 measured the two files that carry a deleted
name today, and the two cases are opposite. `JA4.md` came back as the same blob five days
later, so its deletion corrected nothing. `JA4H.md` never came back: a different file of
278 bytes carries the name, and it corrects a defect the 9137-byte file holds. **A
deletion in the FoxIO repository therefore carries no single meaning**, and a reader must
weigh each sentence.

Apply these four readings, which the user set on 2026-08-08.

1. **The material at the pinned commit outranks a deleted file wherever the two
   disagree.**
2. **Where the deleted text agrees with the pinned material, it corroborates**, and it is
   a strong corroboration, because FoxIO wrote it.
3. **Where the deleted text states a rule the pinned material only draws, record it as a
   rule the pinned material does not state.** Mark the rule uncertain until a second
   FoxIO-authored source that is not the deleted file corroborates it.
4. **Where the deleted text contradicts the pinned material, report both readings and
   rule on nothing.** A contradiction is a finding, and the user decides it.

**A deleted file that states nothing about a subject corroborates no rule about it.** #221
read the deleted `JA4SSH.md` for the rule #214 needs, and the file names no FIN packet, no
connection that closes, and no end of a capture. That negative result confirms R11 of
`docs/specs/foxio/JA4SSH.md` and it answers #214 with nothing.

## How to read one image

**Warning: never copy an image into this repository.** JA4+ carries the FoxIO license and
this project publishes to PyPI. Record the SHA-256 and cite the upstream address instead.

1. Read the image at the pinned commit from a checkout outside this repository.
2. Write the transcription as this project's own prose in `docs/specs/foxio/<METHOD>.md`.
3. Open that page with four facts.
   - The source address.
   - The pinned commit.
   - The retrieval date.
   - The SHA-256 of the image you read.
4. Corroborate every rule against two FoxIO-authored sources that are not the image.
5. Cite the source of every statement.
6. Mark a rule that holds fewer than two corroborations as uncertain.
7. Keep the vector fallback for an uncertain rule.

## The two-corroboration rule

An image carries no text that a tool can search. A person reads it, and a person can
misread it. Two FoxIO-authored sources therefore corroborate each transcribed rule. The
image is the transcribed source, and it counts toward neither of the two.

These sources corroborate:

- The `README.md` of the `ja4` repository, and `technical_details/README.md`.
- The Wireshark plugin documentation.
- The doc comments under `rust/ja4/src/`.
- The Zeek scripts. `docs/specs/foxio/zeek.md` records what each one builds, with a file
  path and a line number for each rule.
- A FoxIO blog post.

Each in-repository source counts at the pinned commit. Cite the file path and the commit,
or the URL and the retrieval date.

**A rule with fewer than two corroborations is uncertain.** Mark it uncertain on the
transcription page. Keep the vector fallback for it. An uncertain rule never changes a
fingerprinter on its own.

### A ruling settles a reading, and it clears no uncertain mark

**No second FoxIO implementation corroborates JA4D6.** The Wireshark dissector is the only
one that writes a JA4D6 value. `zeek/README.md:15` states
`JA4D6 &rarr; ja4d.log (awaiting Zeek DHCPv6 suppport)`. FoxIO ships no Python and no Rust
for the method. No deleted text file covers the method. R16, R19 and R20 of
`docs/specs/foxio/JA4D.md` are uncertain for that one reason.

**#271 asked the user to settle what those three rules measure, and the user settled it.**
Each rule now reads its field at any nesting depth. **The three marks stay.** The mark
counts FoxIO-authored corroborations, and a ruling adds none. Read the two things apart.
A ruling settles what this project builds. A corroboration settles what the reference
states.

## The authority rule

The specification decides intent and schema. The vectors decide the exact bytes where
intent runs out. A provable reference defect is declined and recorded.

`.claude/rules/conformance.md` states the two shapes that decline a defect.
`.claude/rules/external-apis.md` states that the vector fallback needs an image that a
person read and found ambiguous. An image nobody read is not a license to use the
fallback.
