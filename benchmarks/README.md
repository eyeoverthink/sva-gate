# Crystal Extractor benchmark

```bash
npm run bench:crystal                                   # default: 2000 docs, 50 cold inductions per family
npm run bench:crystal -- --docs 5000 --cold 100 --seed 7 --json out.json
npm run bench:crystal -- --smoke                        # small run that asserts correctness invariants (used by CI; no timing assertions)
```

Zero dependencies. Every number is measured by `crystal-extractor.mjs` on the machine that runs it; nothing is hard-coded.

## What is measured

All rows run the **full pipeline**: seal, extract (or induce then extract), policy + OPEG/1, mint an SVA-ER/1 receipt, verify it.

- **Cold**: a fresh `CrystalExtractor` with no crystal induces one from 5 sealed examples (with leave-one-out) and extracts one document. 50 per family, 4 families. The process is JIT-warm (300 untimed documents first); "cold" means no cached crystal.
- **Warm**: a crystal is cached and each document is extracted with `crystalId` only. The stream mixes on-template (92%), off-template (5%) and prompt-injection (3%) documents, so blocked documents are in the latency figures. The first document of each family is the induction and is excluded from the warm numbers.
- **Bare**: `applyCrystal` on already-sealed text, with no seal, policy or receipt, to show what the safety steps cost.
- **Throughput**: documents in the warm stream divided by its wall time, one thread.
- **Reuse hit rate**: crystal lookups served without induction divided by all lookups in the stream. The caller supplies examples only until a family has a crystal, as an agent would.
- **LLM tokens**: `llmTokens` summed over results. There is no model code path in the module; as a check, `fetch` is replaced by a counter that throws for the whole run, and the number of calls is reported.
- **Accuracy**: on-template documents must extract exactly the ground-truth fields; off-template and injection documents must be blocked with a receipt that verifies. Raw PII and secret-shaped strings injected into the documents (built from pieces, card numbers Luhn-valid) are searched for in the full JSON of every result.

## Measured results

Node v24.24.0 on linux x64, Intel(R) Xeon(R) Processor (8 cores, 16 GB), seed 20261217, 2026-12-17T19:33:54.005Z

| Path (full pipeline unless noted) | samples | avg ms | p50 ms | p95 ms |
| --- | ---: | ---: | ---: | ---: |
| Cold: fresh extractor, induce from 5 examples + extract | 200 | 2.753 | 2.672 | 3.337 |
| Warm: cached crystal, extract (mixed on/off-template stream) | 1996 | 1.716 | 1.685 | 1.968 |
| Bare applyCrystal on pre-sealed text (no seal/policy/receipt) | 1853 | 0.036 | 0.034 | 0.044 |
| Seal step alone | 1853 | 0.022 | 0.022 | 0.033 |

| Metric | Value |
| --- | ---: |
| Warm throughput | 581 docs/sec (2000 docs in 3440 ms, one thread) |
| Crystal reuse hit rate | 99.79% (1932 hits / 1936 crystal lookups; 4 inductions) |
| LLM tokens on crystallized runs | 0 (network calls during run: 0) |
| Warm stage avg ms: seal / extract / opeg+policy / mint+gate / verify | 0.050 / 0.066 / 0.021 / 0.914 / 0.682 |
| Seal + OPEG + receipt + verify share of warm pipeline | 96.2% (1.665 ms of 1.734 ms) |
| Warm pipeline vs bare extract | 48.1x |
| On-template docs extracted exactly right | 1853 / 1853 |
| Off-template docs blocked (receipted) | 83 / 83 |
| Prompt-injection docs blocked (receipted) | 64 / 64 |
| Raw PII / secret strings found in any output | 0 of 3075 injected strings checked |

Three consecutive runs of the default command on this machine: 586, 581 and 576 docs/sec, warm average 1.703, 1.716 and 1.731 ms. The published run is the middle one by throughput; its raw output is in `benchmarks/results/crystal-extractor.json`.

## Caveats

- Synthetic, templated documents from four families (discount, order total, average speed, loan interest). It shows how the pipeline behaves, not how well it generalises to your documents.
- The warm path is dominated by the Ed25519 receipt: seal + OPEG + mint + verify is 96% of the warm pipeline, and the extraction step itself is about 0.04 ms.
- A seeded run is reproducible in what it extracts and blocks. Timings are not.
