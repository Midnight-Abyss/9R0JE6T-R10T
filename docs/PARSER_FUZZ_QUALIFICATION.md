# Parser fuzz qualification record

**Qualification baseline:** Morrow main at 2fac2c2
**Campaign host:** Ubuntu 24.04, Linux x86-64, Python 3.12.3
**Fuzzer:** Atheris 3.1.0 (optional fuzz extra; installed only in the isolated lab test virtualenv)
**Target policy:** static parser entry points only; no analysed binary was executed.

## Corpus

- 13 deterministic starter seeds: synthetic ELF, PE, Mach-O, ZIP, PDF, OLE2 and PyInstaller inputs, plus three compiled ELF fixtures.
- A 121-second coverage-guided campaign expanded the working corpus to 390 files.
- libFuzzer corpus merge retained 166 coverage-minimizing seeds (1.8 MiB).
- The 166 minimized seeds came from the original 13-seed starter corpus. A 14th named seed was added after Python 3.10 cross-version replay exposed the empty-filename ZIP edge case.
- The committed corpus is tests/fuzz_corpus/: 180 files, approximately 1.9 MiB.
- scripts/fuzz_binary_parsers.py --replay-corpus tests/fuzz_corpus replays the complete committed corpus without Atheris.

## Coverage-guided campaign

Command:

    python scripts/fuzz_binary_parsers.py tests/fuzz_corpus -max_total_time=120 -timeout=3 -rss_limit_mb=1024

Observed results:

| Metric | Result |
|---|---:|
| Elapsed campaign time | 121 seconds |
| Executed inputs | 25,345 |
| Average throughput | 209 executions/second |
| Coverage edges | 681 |
| Feature count | 1,195 |
| New corpus units before merge | 241 |
| Peak RSS | 68 MiB |
| Crash artifacts | 0 |

The initial campaign used the original 13-seed starter corpus plus mutations and corpus evolution. The empty-filename ZIP regression seed was added after the campaign during Python 3.10 CI replay; it was not part of the 25,345-run campaign. Atheris/libFuzzer reported a default maximum generated input length of 1 MiB for this run; this is below the harness's 8 MiB general input cap. ELF inputs have a separate 1 MiB cap.

## Interpretation and remaining limits

- No crash, timeout, or memory-limit failure was observed in this campaign.
- Coverage-edge and feature counts are instrumentation counters, not percentages of parser coverage.
- This is one bounded Linux x86-64 campaign. It does not establish exhaustive parser safety, Windows/macOS behavior, ARM64 host behavior, or coverage of all malformed format variants.
- The committed replay corpus is a deterministic regression input set. The Python 3.10 empty-ZIP-name crash was fixed and retained as a regression case. This does not replace longer, repeated, format-isolated fuzz campaigns.
- Any future crash must be minimized, retained as a regression seed, and fixed without suppressing unexpected parser exceptions.
- The parser harness treats only its explicit cooperative work-budget cancellation as an expected stop; unexpected exceptions remain visible to the fuzzer.
