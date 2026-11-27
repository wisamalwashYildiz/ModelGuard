# ModelGuard v1.5: measured security-obligation transfer (frozen literature)

## What is actually approved

An isolated HTTP test is performed on a Git-blob-verified upstream commit `847cfc...` **with no model artifact installed**. Four *local observations* are approved only if all pass: the service starts and `/health` returns 200; health identifies the missing model as `degraded`; `/predict` returns 503; and the structured error is `model_not_loaded`. This is **not** a signed baseline, a deployed build attestation, or a universal security proof.

## Genuine independent upstream change

The transition `847cfc... -> 668ae8...` is an actual upstream packaging commit. It changes repository bytes but, based on the pinned history, does not change the tracked core modules. The scoped obligation evidence can be reused under the pinned-runtime and dependency assumptions, while a whole-repository byte-hash baseline must invalidate its entire record. **This case does not demonstrate source-level semantic novelty**, as a correct scoped byte-hash baseline also reuses it.

## Research-controlled source changes

The added monitoring-only dashboard body modification is deliberately **research-authored** and changes a tracked source file. The verifier checks the full parsed AST of `app/monitoring.py`, except for the body of the unused dashboard rendering function, and requires the other three tracked core source files to match exactly. The absent-model HTTP obligation does not invoke this dashboard function. This is a narrow effect-isolation argument contingent on normal Python imports and no reflection/monkeypatching. It is not a general-purpose Python proof.

Research-authored regressions change HTTP error status, degraded health reporting, and the error code respectively. Their affected obligations are independently checked through actual HTTP tests. Unsafe certificate reuse causes the campaign to fail.

## Baselines and novelty

Compare (i) whole-repository byte fingerprint; (ii) four-file exact source identity; (iii) restricted source-isolation AST; (iv) execution of all probes for each release. Compare on the **same scenarios and obligations**. Do not claim speed improvement from wall-clock timings of a handful of processes.

**Evidence standard:** Zero wrong reused claims is established only for these selected scenarios under the runtime test oracle, not all possible programs/traffic. Any novelty claim must remain confined to the measured benefit over the chosen frozen baselines. Do not cite additional papers without the user's explicit approval.

## Running

Extract this add-on at the project root (do not replace v1.5), then run `Run_ModelGuard_Decisive_Obligation_Transfer.ps1` using Windows PowerShell 5.1. Historical Git snapshots must already exist under `results/upstream_commit_cache` from the earlier independent history audit. Results will be stored under `results/decisive_obligation_transfer`.
