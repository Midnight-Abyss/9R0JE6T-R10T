# License-clean corpus sourcing plan - 2026-12-18

This document answers one question: **where can Morrow obtain real, license-verified
evidence for the 40 unqualified domains, without purchasing a corpus?**

It is a sourcing plan, not a qualification claim. Nothing here counts toward a
domain until an acquisition run has produced records with a pinned immutable
revision, a verified license, a SHA-256, a current-revision analysis and an
independent oracle agreement.

## 1. What "qualified" actually requires

From `scripts/audit_scope_evidence.py`, a domain qualifies only when it has:

| Requirement | Default | Source |
|---|---|---|
| Distinct real evidence units | >= 10 | `minimum_distinct_evidence` |
| Distinct eligible source families | >= 3 | `minimum_distinct_source_families` |
| Analyzed at the domain's current revision | all | `morrow_commit == expected_revision` |
| Independent oracle agreement | all | `oracle_checks[].outcome == agree` |
| License status | `verified` | `license.status` |
| Source revision | immutable (tag/commit/digest) | `immutable_revision()` |
| Oracle disagreements | 0 | `maximum_oracle_disagreements` |

Eligible real classes are `upstream_binary`, `compiled_upstream_source`,
`reproducible_build`, `live_dataset` and `formal_vector`. Generated fixtures,
environment samples and malformed corpora never count.

Two consequences drive this plan:

1. **Count is rarely the problem; family diversity and licensing are.** Several
   domains already hold ten or more real units but fail on one of those two.
2. **`formal_vector` is a first-class real class.** Published standard test
   vectors from a permissively licensed standards body qualify. This is the
   only honest route for the ten encoding domains, which are algorithms rather
   than file formats.

## 2. Verified source catalogue

Licenses below were checked during this session against the upstream repository
or site, not recalled from memory. "Verified" means the licence text or SPDX
identifier was read.

| Source | Licence | How verified | Best domains |
|---|---|---|---|
| Crystallography Open Database (COD) | **CC0-1.0** (public domain dedication) | `crystallography.net/cod` states all data dedicated to the public domain | binary_alloys, binary_compounds |
| OQMD (Open Quantum Materials DB) | **CC-BY 4.0** | `oqmd.org/download` licence line | binary_alloys |
| Metamath `set.mm` | **CC0-1.0** | `metamath/set.mm` `LICENSE` | binary_math |
| MicroPython | **MIT** | `micropython/micropython` `LICENSE` | uf2, intel_hex |
| Zephyr RTOS | **Apache-2.0** | GitHub licence API | intel_hex, srec |
| `cilium/ebpf` | **MIT** | GitHub licence API | ebpf |
| `libbpf/libbpf-bootstrap` | **BSD-3-Clause** | GitHub licence API | ebpf |
| `aya-rs/aya` | **Apache-2.0** | GitHub licence API | ebpf |
| `XboxDev/nxdk` | **MIT** (+ Apache-2.0, CC0-1.0, NCSA per `LICENSES/`) | GitHub contents API | xbe |
| Open Tree of Life (`opentree`) | **BSD-2-Clause** | GitHub licence API | binary_trees |
| Raspberry Pi firmware | **GPL-2.0** (proprietary blobs excluded) | repo `LICENCE`/`COPYING`; `.dtb` files only | dtb, raw_firmware |
| Linux kernel | **GPL-2.0** | `COPYING` | kernel_modules, ebpf, dtb |
| Wine | **LGPL-2.1** | `LICENSE` | com, pe |
| Open Watcom v2 | **Sybase Open Watcom Public License 1.0** - R&D/Personal Use only | `license.txt` read in full | ne, le_lx |
| Unicode Character Database | **Unicode License v3** (permissive) | UCD `LICENSE` | unicode, ascii, ebcdic |
| radare2-testbins | **no licence declared** | repo has no licence file | research-only, never counts |

### Sources that do **not** clear the bar

- `radareorg/radare2-testbins` - no licence; already used for local research
  only, correctly excluded from qualification.
- ESA Gaia DR3 - CC BY-NC 3.0 IGO. Non-commercial. Usable for research, but
  needs an owner decision before it is recorded as a product licence basis.
- ATNF PSRCAT - no machine-readable licence; citation-only terms. Needs an
  owner/legal read before it can be `verified`.
- Kalshi market data - API terms, not an open licence. Needs terms review.
- Microsoft XEX / signed console formats - no lawful public source.

## 3. Per-domain plan

### 3.1 Domains with zero evidence (8)

| Domain | Family 1 | Family 2 | Family 3 | Method |
|---|---|---|---|---|
| `macho_fat` | clang cross-compiled BSD source | Apple open-source releases (APSL) | `lipo`-joined mixed slices | `compiled_upstream_source`; needs pinned clang + recipe |
| `coff` | mingw-w64 built MIT source | LLVM `-target x86_64-windows-gnu` | MSVC-free COFF from `wine` build | `compiled_upstream_source` |
| `com` | Wine-built COM DLLs (LGPL) | ReactOS (GPL-2.0) | MinGW COM test servers (MIT) | `compiled_upstream_source` |
| `static_archive` | Debian `.a` from GPL/MIT packages | Alpine `apk` `-dev` archives | `libc.a` from musl (MIT) | `upstream_binary` |
| `shared_library` | Debian `.so` (per-package licence) | Alpine `.so` | Fedora RPM `.so` | `upstream_binary` |
| `uf2` | MicroPython (MIT) | Adafruit CircuitPython (MIT) | `adafruit/nrf52-bootloader` (MIT) | `upstream_binary`; implemented in this change |
| `dtb` | Raspberry Pi firmware (GPL-2.0) | Debian `linux-image-*-arm64` (GPL-2.0) | Fedora kernel-core (GPL-2.0) | `upstream_binary` + `dtc` oracle |
| `pic_shellcode` | **no engine exists** | - | - | needs new analyzer before any sample counts |

### 3.2 Domains below ten or family-poor (6)

| Domain | Have | Gap | Plan |
|---|---|---|---|
| `aout` | 3 upstream | 7 units, families | NetBSD 1.x release sets (BSD-2/3), OpenBSD snapshots, `pdp11` toolchain output |
| `ne` | 3 upstream | 7 units, licence | Open Watcom-built samples (R&D-only basis), FreeDOS GPL binaries |
| `le_lx` | 6 upstream | 4 units | Open Watcom LE output, DOSBox-X test binaries |
| `intel_hex` | 8 upstream | 2 units, families | Zephyr (Apache-2.0), MicroPython (MIT), TinyUSB (MIT); `objcopy` oracle |
| `ebpf` | 6, one family, unknown licence | licence + 2 families | `cilium/ebpf` MIT, `libbpf-bootstrap` BSD-3, `aya` Apache-2.0; compile >=10 EM_BPF objects; oracle = `readelf`/`llvm-objdump`/`bpftool` |
| `kernel_modules` | 3 upstream, 7 fixtures | 7 units, families | Linux GPL-2.0 modules across three kernel trees; oracle = `modinfo`/`readelf` |

`ebpf` is the best-defined of these: NQ-031 already names the three families and
the licence of each is verified above.

### 3.3 Domains with ten-plus units blocked on licence or family (6)

| Domain | Blocker | Plan |
|---|---|---|
| `xex` | 10 units, all licence-unknown | No lawful public source. Keep unqualified; do not launder via fixtures. |
| `apk_dex` | 10 units, family unclear | F-Droid index gives per-app SPDX licence + APK hash; select >=10 Apache-2.0/GPL apps from >=3 maintainers |
| `wasm` | 10 units, 2 unresolved Wasmtime disagreements | Resolve disagreements first, then add crates.io MIT/Apache wasm artifacts |
| `raw_firmware` | 11 units | OpenWrt (GPL-2.0) and Zephyr (Apache-2.0) images for family spread |
| `srec` | 16 units | Already above ten; verify family spread and current-revision analysis |
| `core_dump` | 9 real units | Produce dumps from permissively licensed open-source programs (crash-only, never executed by Morrow) |

### 3.4 Encoding domains (10) - `formal_vector` route

These are algorithms, not container formats. Real evidence is a published
standard vector with a permissive licence.

| Domain | Vector source | Licence |
|---|---|---|
| `unicode` | Unicode Character Database test files (`NormalizationTest.txt`, `BidiTest.txt`) | Unicode License v3 |
| `ascii` | Unicode/IANA character-set mappings; public-domain text | Unicode License v3 / public domain |
| `ebcdic` | Unicode `EBCDIC-*.TXT` mapping tables | Unicode License v3 |
| `bcd` | ISO 8583 / EMV public test vectors; Zephyr RTC driver vectors | permissive / Apache-2.0 |
| `gray` | Open-source encoder test suites (grbl, MIT) + datasheet tables | MIT |
| `excess3` | Reference-implementation test suites | MIT/Apache-2.0 |
| `weighted_codes` | Reference-implementation test suites (2421/5421) | MIT/Apache-2.0 |
| `parity` | ECC reference vectors | MIT/Apache-2.0 |
| `hamming` | Hamming(7,4) standard vectors | MIT/Apache-2.0 |
| `binary_blob` | Public-domain raw corpora with recorded provenance | CC0/PD |

Every one of these needs the *vector file* pinned and hashed, and the
`formal_vector` class recorded, not `generated_fixture`.

### 3.5 Scientific, materials, mathematics and finance (8)

| Domain | Family 1 | Family 2 | Family 3 |
|---|---|---|---|
| `binary_alloys` | COD (CC0) | OQMD (CC-BY 4.0) | Zenodo CC-BY-4.0 set already acquired |
| `binary_compounds` | COD (CC0) | PubChem (public domain, per-record check) | ChEBI (CC BY 4.0) |
| `binary_math` | Metamath `set.mm` (CC0) | Wikidata binary-operation items (CC0) | Open-source math test suites (MIT) |
| `binary_relations` | Wikidata relation statements (CC0) | DBpedia (CC BY-SA - check) | Open-source relation datasets (MIT) |
| `binary_trees` | Open Tree of Life (BSD-2) | GBIF taxonomy (CC BY 4.0) | TreeBASE (check terms) |
| `binary_stars` | NASA Exoplanet Archive (US Gov, public domain) | Gaia DR3 (CC BY-NC - owner decision) | AAVSO (check) |
| `binary_pulsars` | ATNF (no licence - owner/legal) | EPN database (check) | Published machine-readable tables (check) |
| `binary_options` | Kalshi (API terms) | Deribit public API (check) | Polymarket public API (check) |

`binary_alloys` is the strongest: CC0 + CC-BY-4.0 + an already-acquired
CC-BY-4.0 Zenodo family is three independent families with no legal ambiguity.
`binary_compounds` is next, with COD as a CC0 anchor.

## 4. What is automatable now

| Work | Blocked on | Effort |
|---|---|---|
| UF2 corpus from MicroPython + CircuitPython | nothing | small - **implemented in this change** |
| DTB corpus + `dtc` oracle | sandbox for `dtc` | small |
| Intel HEX / SREC from Zephyr + MicroPython + TinyUSB | sandbox for `objcopy` | small |
| eBPF licensed corpus (NQ-031) | sandbox toolchain (clang, bpftool) | medium |
| COD ingest for alloys/compounds | extension of `acquire_live_domain_data.py` | medium |
| Unicode `formal_vector` ingest for encodings | extension of the same pipeline | medium |
| F-Droid APK/DEX corpus | F-Droid index parsing + DEX oracle | medium |
| `pic_shellcode` | a new analyzer engine | large |
| `xex` | lawful source does not exist | blocked |

## 5. Rules this plan keeps

- No target is executed, loaded or run. Everything is inert bytes.
- Fixtures and unknown-licence samples never count, however many are collected.
- Every record carries an immutable revision, a licence basis, a SHA-256 and an
  independent oracle outcome.
- A source with no licence is recorded as `unknown`, not assumed permissive.
- Copyleft sources are used as *evidence*, with the licence recorded verbatim;
  Morrow does not redistribute them.

## 6. Next actions

1. Land the UF2 acquisition and re-run the scope audit.
2. Add DTB and Intel HEX/SREC acquisition on the same pattern.
3. Start NQ-031 (licensed eBPF) - the best-defined remaining blocker.
4. Extend the live-data pipeline with COD (CC0) for alloys and compounds.
5. Ask the owner for a decision on the three non-open sources: Gaia (NC),
   ATNF (no licence), Kalshi (API terms).
