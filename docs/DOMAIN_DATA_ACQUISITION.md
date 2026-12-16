# Domain data acquisition record

**Collection date:** 2026-12-15  
**Execution host:** isolated Morrow EC2 research instance in ap-south-1  
**Purpose:** exercise domain-specific ingestion, schema validation, provenance handling, and deterministic reference computations. This is not a security-labelled training set.

## Normalized record inventory

The cloud corpus contains 80 records, ten per domain:

| Domain | Records | Data class | Source / method |
|---|---:|---|---|
| Binary stars | 10 | Observational catalogue sample | Gaia DR3 non-single-star SB1 table via VizieR |
| Binary pulsars | 10 | Observational catalogue sample | ATNF PSRCAT database package |
| Binary alloys | 10 | Third-party materials dataset sample | Zenodo record 7540840, binary_alloy.csv |
| Binary compounds | 10 | Third-party compound-property records | NIH PubChem PUG REST |
| Binary arithmetic | 10 | Synthetic reference vectors | Morrow-generated |
| Binary relations | 10 | Synthetic reference vectors | Morrow-generated |
| Binary trees | 10 | Synthetic reference vectors | Morrow-generated |
| Binary options | 10 | Synthetic payoff scenarios | Morrow-generated; not market quotes |

The normalized JSONL and acquisition manifest are retained on the EC2 research volume under the Morrow domain-data workspace. Third-party raw data is kept outside Git. Source hashes and acquisition metadata are recorded locally.

## Source provenance and licensing

- **Gaia DR3:** VizieR table I/357/tbosb1, queried through the Harvard VizieR mirror. Cite ESA/Gaia/DPAC and the relevant Gaia DR3 catalogue papers. Do not assume unrestricted commercial redistribution; review the exact Gaia table's applicable data terms before redistribution or training.
- **ATNF PSRCAT:** downloaded from the official ATNF pulsar catalogue package endpoint. The package did not include a license statement in the acquisition record. Keep the extracted database and derived records local until the exact release terms are confirmed; cite the ATNF catalogue and Manchester et al. (2005) where appropriate.
- **Binary alloy dataset:** downloaded from Zenodo record 7540840. Preserve the DOI and record metadata. The dataset's exact license expression must be checked against the record metadata before redistribution or commercial training.
- **PubChem:** records were retrieved through PUG REST. PubChem states that it aggregates data from many contributors and that contributor-specific license information may apply. Review provenance and licensing at the source-record level; do not assume every PubChem field is uniformly licensed.
- **Synthetic vectors:** first-party Morrow fixtures. They are deterministic tests, not observed science or market data.

## Binary artifact fixtures generated on EC2

These are generated test artifacts, not third-party downloads. They exercise format parsers and independent tooling:

| Family | Generated samples | Validation status |
|---|---:|---|
| COFF object | 10 | Morrow parsed all ten real objects (six sections and sixteen symbols each); independent deep differential reader pending |
| System V/GNU ar archive | 10 | Morrow parsed all ten real archives; each contains one COFF member; independent deep differential reader pending |
| eBPF ELF | 10 | Morrow static decoder + readelf architecture validation |
| Intel HEX | 10 | Morrow parser + GNU objcopy round-trip |
| Motorola S-record | 10 | Morrow parser + GNU objcopy round-trip |
| UF2 | 10 | Morrow parser and regression validation; independent oracle pending |
| DTB/FDT | 10 | Morrow parser + dtc validation |
| JVM classfile | 10 | Morrow classfile parser |
| JAR | 10 | Morrow bounded archive parser and CRC validation |
| ELF shared object | 10 | Morrow ELF analyzer + readelf ET_DYN validation |
| Universal Mach-O | 10 | Morrow identifies two slices (ARM64 and x86_64) in all ten; file(1) independently confirms universal containers; per-slice offset/size differential review pending |
| DOS COM candidate | 10 | Generated; file(1) recognition; Morrow detection remains extension-hinted and low confidence |
| Original Xbox XBE | 1 real / 10 synthetic test fixtures | NXDK triangle sample parsed (7 sections, certificate/title metadata, retail entry-point candidate); 17 synthetic regression cases pass; 9 more real samples needed for the ten-sample target |
| Raw PIC fragments | 10 | Generated; architecture-explicit analyzer still pending |
| Raw firmware images | 10 | Generated; address-map and image-base analysis still pending |

Generated samples are useful parser fixtures but do not replace representative third-party production binaries, adversarial samples, or independent semantic ground truth.

## Original Xbox XBE sample

- Acquired `triangle.xbe` from the public XboxDev/ghidra-xbe test corpus. Its companion README attributes it to the XboxDev/nxdk `samples/triangle` example and cites source commit `f998bdca9e7a7d2360ab3d464c91ff45745b111a`.
- File size: 163,840 bytes; SHA-256: `420d47ee31063ba6bcc2f6836c87467b46f5ad074b380ef115e0e16042d81eeb`.
- Independent `file(1)` identification reports a Microsoft Xbox executable. Morrow parsed the certificate (title `triangle`, seven sections), recovered one in-range retail entry-point candidate, and emitted no structural warnings.
- Signature verification was not performed; execution was not performed. Binary redistribution rights are not independently established, so the sample remains local. Hash and parser evidence: `training_data/manifests/xbe_samples.json`.

## Downloaded legacy executable samples

- Ten real Xbox 360 XEX2 samples were downloaded from the public ParseXboxMetadata example corpus under examples/xex/.
- Each downloaded file's SHA-1 matched the upstream example README's published checksum.
- All ten samples were parsed through Morrow's XEX2 analysis pipeline. Observed optional-header counts were 13 or 14; image-size and payload-offset metadata were extracted.
- Morrow validates the fixed header, optional-header table, variable/fixed optional-data bounds, and security-info extent. It does not decrypt, decompress, verify the console signature, extract the wrapped PE, or execute the sample.
- The XEX files remain on the EC2 research volume and are not committed to Git. The upstream README points to Microsoft-hosted examples, but this acquisition does not establish redistribution rights; keep the samples local pending a rights review. SHA-1 and SHA-256 provenance is tracked in training_data/manifests/xex2_samples.json.

Source repository and sample index: https://github.com/Deterous/ParseXboxMetadata/tree/main/examples/xex/

## Training-readiness decision

- No vulnerability-positive or verified-negative security labels were assigned.
- Format recognition, successful parsing, scientific measurements, and synthetic payoff results are not security labels.
- No model training or fine-tuning is authorized by this acquisition.
- Training remains blocked on source-specific licensing, independent label adjudication, family-aware split integrity, verified negative controls, and held-out evaluation.

## Reproduction endpoints

- Gaia DR3 catalogue table: https://vizier.cfa.harvard.edu/viz-bin/asu-tsv?-source=I%2F357%2Ftbosb1&-out.max=10
- ATNF PSRCAT package: https://www.atnf.csiro.au/research/pulsar/psrcat/downloads/psrcat_pkg.tar.gz
- Zenodo binary alloy record: https://zenodo.org/records/7540840
- PubChem PUG REST: https://pubchem.ncbi.nlm.nih.gov/rest/pug/


## Live domain refresh — 2026-12-15

A reproducible live refresh was acquired from the research instance on 2026-12-15 UTC. The acquisition script is scripts/acquire_live_domain_data.py; it writes raw snapshots and normalized JSONL outside Git under /home/reforge/morrow-external/domain-data/live-YYYYMMDD/.

| Domain | Fresh records | Source | Evidence class |
|---|---:|---|---|
| Binary stars | 10 | Gaia DR3 SB1 via VizieR table I/357/tbosb1 | Observational catalogue |
| Binary pulsars | 10 | Current ATNF PSRCAT package (psrcat.db) | Observational catalogue |
| Binary alloys | 10 | Zenodo record 7540840, binary_alloy.csv | Third-party materials dataset |
| Binary compounds | 10 | NIH PubChem PUG REST | Public chemical records |

The refresh produced 40 records in live_domain_samples.jsonl and live_domain_manifest.json. Each record binds to a source snapshot name and SHA-256, collection timestamp, source URL, and license-review status. Zenodo record 7540840 declares CC-BY-4.0; the manifest records that exact identifier. Gaia/ESA terms, ATNF package terms, and PubChem contributor provenance remain subject to source-specific review. Raw snapshots include the Gaia TSV query, ATNF package and extracted psrcat.db, Zenodo metadata and binary-alloy CSV, and ten individual PubChem property responses.

The ATNF archive was inspected and only the expected psrcat_tar/psrcat.db data member was extracted. No archive program was executed. The Zenodo fetch selected the explicitly named binary_alloy.csv file; it did not substitute the accompanying quaternary_alloys.csv.

**Important:** these are live scientific/materials records, not executable samples and not vulnerability labels. All records remain security_label_status=unreviewed and training_eligible=false. Verify Gaia/ESA, ATNF and PubChem source-specific terms before redistribution or model training; the Zenodo alloy dataset is declared CC-BY-4.0 and requires attribution. Fine-tuning remains blocked.

Validate a retained live refresh with:
python scripts/validate_live_domain_manifest.py --manifest /path/to/live_domain_manifest.json --jsonl /path/to/live_domain_samples.jsonl

The validator checks record counts, per-domain counts, unique identities, snapshot bindings, SHA-256 integrity, and the training-readiness guardrails.


## Alloy crystal-structure lineage — 2026-12-16

The live alloy acquisition now retains the source structure representation alongside each selected record:

- JARVIS-DFT: source `atoms.lattice_mat`, `atoms.coords`, `atoms.elements` and the explicit `atoms.cartesian` coordinate-convention flag.
- OQMD: retain the provider `duplicate_entry_id`, `unit_cell` and `sites` fields in the same pinned QMPY REST response. The observed `sites` representation is a list of strings such as `Element @ x y z`; preserve the exact source form rather than reinterpreting it.
- Each retained structure representation receives a SHA-256 fingerprint over its exact canonical JSON representation. Non-finite or oversized (>1 MiB) representations are rejected for fingerprinting; candidates without a usable fingerprint are not selected into the alloy batch.
- OQMD's `duplicate_entry_id` is preserved as a provider-supplied same-crystal-structure reference.

**Critical limitation:** these are exact source-representation hashes, not symmetry-normalized crystallographic fingerprints. They do not detect equivalent structures represented with different unit cells, origins, axis permutations, fractional-coordinate conventions or symmetry settings. The OQMD provider duplicate reference is useful within OQMD, but does not independently prove cross-provider equivalence. The OQMD structure fields are covered by the same immutable response snapshot SHA-256 as the associated metadata. Do not claim cross-source structural deduplication is complete. A later, separately tested crystallographic normalization/matching stage (e.g. spglib standardization with pinned tolerances and conservative inconclusive handling) is required.

The OQMD endpoint returned HTTP 502 across repeated attempts in runs `49743241074` and `49744187419`. A prior successful run `49743125781` acquired the exact 1,000-row QMPY response with structure fields; its raw snapshot SHA-256 is `11382409a8ca4073a9f77f6c4af24d060ff8a8b4a2315e03806a1bfb1b6ce1fb`. Draft PR #63 adds an optional fallback to that prior GitHub Actions artifact (`16974105272`, run `49743125781`), but only after an upstream fetch error and only after verifying this exact SHA-256. The fallback is time-limited by the artifact retention date (2026-12-30); it is not a substitute for a fresh upstream snapshot when OQMD is healthy.

The acquisition change is under draft PR #63. It does not import live rows into the checked-in evidence manifest and does not enable fine-tuning.

Provider references:
- OQMD REST API documents `duplicate_entry_id` and related metadata fields: https://static.oqmd.org/static/docs/restful.html
- OQMD REST API documents `unit_cell`, `sites` and `duplicate_entry_id` as selectable fields: https://static.oqmd.org/static/docs/restful.html
- QMPY's `Atom.coord` and `cart_coord` definitions establish fractional-to-Cartesian conversion against the cell: https://github.com/wolverton-research-group/qmpy/blob/dede5bdf4aa3ea1187a7bc273e86336c24aadb25/qmpy/materials/atom.py
- JARVIS documents its JSON database and `Atoms.from_dict` structure representation: https://github.com/usnistgov/jarvis/blob/master/docs/source/databases.rst
- Spglib documents standardized-cell/primitive-cell APIs and their symmetry tolerance: https://spglib.readthedocs.io/en/stable/python-interface.html


## Binary-code fixture corpus

Morrow now includes strict encoders/decoders for 8421 BCD, 2421 and 5421 weighted codes, reflected Gray code, Excess-3, ASCII, EBCDIC CP037, UTF-8/UTF-16LE/UTF-16BE, byte-level even parity, Hamming(7,4) single-error correction, and opaque BLOB preservation. The implementation is in reverse_forge/binary_encodings.py.

Run scripts/build_encoding_corpus.py to create ten deterministic byte-level fixtures for each applicable capability. The output is under training_data/encoding_samples and has a per-sample SHA-256 manifest. These are synthetic implementation fixtures, not third-party downloads, observed records, or security labels. The Hamming(7,4) decoder performs single-bit correction; without an overall parity bit it cannot reliably distinguish all multi-bit error patterns.


## Legacy executable and firmware parser implementation — 2026-12-15

Morrow now includes:
- `reverse_forge/aout_engine.py`: bounded PDP-11 16-bit a.out header and segment extent parser. It does not claim generic BSD a.out support or decode relocation/symbol records.
- `reverse_forge/legacy_exe_engine.py`: bounded NE segment-table and LE/LX object/page-map structural parsers. NE entry bundles, resources, relocations and LE/LX page payloads/fixups are not decoded yet.
- `reverse_forge/firmware_record_engine.py`: Intel HEX and Motorola S-record checksum, count, address, overlap, EOF/termination and budget validation.
- ELF machine mapping recognizes EM_PPC64 (0x15).

Real corpus checks: PDP-11 hello2 parsed as OMAGIC (2,320-byte text, 322-byte data); anim8.exe parsed as NE; five LE/LX candidates parsed structurally; two Intel HEX images parsed to 32,768 bytes each; three EM_BPF ELF samples each yielded one executable section; one MDMP and one ELF ET_CORE sample parsed. XBE triangle.xbe parsed; crash.xbe was rejected as a malformed negative. Incomplete and malformed samples are not counted as successful decodes.

The pinned radare2-testbins corpus contains 53 artifacts and remains local-only because its repository license declaration was not found. See training_data/manifests/radare2_testbins.json. Do not redistribute or train on these samples pending rights review.


## Secondary pinned S-record / XBE sample batch

Five additional S-records were acquired from jack-mil/srec at commit ea2c397d488c25c284667b3943bbaa7fd38e239f. Two pass Morrow's S-record parser (lab11: 65 bytes; lab12: 75 bytes); three are retained as checksum-negative cases. Together with the earlier seq.srec incomplete sample, six upstream S-record candidates are indexed. A second upstream source sample, test.xbe, was acquired from sp00nznet/xboxrecomp at commit e71693bb389e604cefd2f39dc35cc18b1a8ff5c2; Morrow parsed one section without warnings. The XBE sample is not signed according to file(1); no signature verification or execution was performed.

The manifest is training_data/manifests/secondary_samples.json. The S-record source repository has no LICENSE file surfaced in its tree; keep the binaries local-only pending rights review. The XBE source repository declares MIT, but binary-level provenance still requires review.


## Expanded S-record upstream corpus

The new commit-pinned batch contains 11 unique upstream S-record files across seven repositories. Ten pass Morrow's parser, with record counts from 2 to 1,469, data payloads from 23 to 26,722 bytes, and one to three reconstructed address segments. One UDSDemo image is retained as a negative case because it mixes S1 and S2 data record types, which the current parser rejects conservatively. All 11 hashes match the manifest; no file was executed. Combined with the six earlier candidates, the S-record inventory is 17 upstream files, 12 accepted and five negative cases. Repository license metadata is recorded but does not establish binary redistribution rights; retain local research copies pending review.

The parser's S5/S6 count-record handling was also corrected: count-record width is independent of the data-record address width. Regression tests now cover S5 with S2 data and S6 with S1 data.


## XBE locally compiled source corpus

Ten distinct XBE samples were built from XboxDev/nxdk at commit 848bc0e9b4cfbc07905b95acd63d7a08f82f89dc: hello, hello++, triangle, led, gamma, gamma-fade, usb, httpd, httpd_bsd and winapi_drivelist. All ten outputs have unique SHA-256 values, are identified by file(1) as unsigned Microsoft Xbox executables, and parse through Morrow with four sections and no warnings. They were not executed. This is compiled-source coverage, not ten downloaded retail binaries. The NXDK repository contains multiple third-party components and licenses; individual sample licensing and binary redistribution rights are not assumed. Keep outputs local-only pending review.

Reproduction script: scripts/build_nxdk_xbe_samples.sh. Manifest: training_data/manifests/xbe_build_samples.json.


## Legacy executable fixture batch

Generated 20 distinct binary fixtures with scripts/generate_legacy_fixture_corpus.py: seven PDP-11 a.out, eight NE and five LE/LX. All passed the corresponding Morrow parser and have unique SHA-256 hashes. These are synthetic parser fixtures, not upstream samples or vulnerability labels. The manifest records exact hashes, byte sizes, formats and parser outcomes. The combined evidence totals for a.out, NE and LE/LX now reach ten, while upstream binary counts remain 3, 2 and 5 respectively.


## Kernel-module analysis

KernelModuleAnalyzer now performs bounded static metadata inspection over ELF ET_REL candidates: .modinfo parsing, module-structure detection, relocation and executable-section inventory, symbol-table/BTF/__versions presence and signature-marker detection. It does not load modules, apply relocations or verify signatures. Seven synthetic module-shaped fixtures across six architectures pass the parser. They are not claimed loadable; three previously inventoried upstream .ko samples still require validation against this engine.


## ELF core-dump analysis

CoreDumpAnalyzer validates ELF ET_CORE containers, bounded PT_NOTE/PT_LOAD extents and aligned note records. It inventories CORE/GNU note types and records descriptor hashes, but does not decode register-state or NT_FILE payloads, map memory, or execute a dump. Three synthetic fixtures across x86-64, AArch64 and RISC-V pass the parser; seven upstream dump candidates remain a separate evidence class. Windows minidump support remains incomplete.


## Live observational/materials refresh — 2026-12-15 19:27:39 UTC

A new HTTP refresh produced 40 records (ten each) for binary stars, binary pulsars, binary alloys and binary compounds. The run was validated with scripts/validate_live_domain_manifest.py, including raw snapshot SHA-256 checks.

Local corpus directory: /home/reforge/morrow-external/domain-data/live-20261216-refresh-002. Raw data and normalized JSONL remain outside Git pending source-specific terms review. A sanitized provenance manifest is committed at training_data/manifests/live_domain_refresh_20261216.json.

Snapshot SHA-256:
- Gaia DR3 SB1 TSV: cc4128c5f7c32140b870aab1a2d7058bacb8ca83a9e88ac9725e3befd28daf31
- ATNF psrcat.db: bac32471fef3e60cfd734f1db85503a9bd0a565018cb98edff54475f87eb642f
- Zenodo 7540840 binary_alloy.csv: ff2522e41ac3bd67814e3b85e27e5ab16ac75981f0f9a9fa79174528eebe240e
- PubChem: ten per-compound JSON response hashes are recorded in the manifest.

All 40 records remain unreviewed, training_eligible=false and without vulnerability labels. Fine-tuning remains blocked. The alloy source declares CC-BY-4.0; Gaia/ESA, ATNF and PubChem contributor terms still require source-specific review.
