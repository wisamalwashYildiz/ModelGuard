# ModelGuard

Change-aware security-contract verification and evidence reuse for evolving intrusion detection systems.

Research artifact accompanying the manuscript by Wisam Makki Alwash, Belal Al-Khateeb, and Hasan Hüseyin Balık. This is the revised research artifact (v1.1.0), not a claim of journal acceptance or production certification.

## Contents and scope

- `modelguard/`: research implementation (package version 1.5.0).
- `experiments/`: benchmark, source-checking, HTTP and evidence-transfer campaigns.
- `tests/`: validation tests; some require externally acquired inputs.
- `results/`: archived numerical evidence, including historical controls and reruns. Do not aggregate unlike campaigns.
- `docs/`: selected methodological notes, including the certificate soundness correction.
- `RELEASE-PROVENANCE.json`: original hashes, omissions, redactions and retained hashes for all 327 inventoried files.
- `ARTIFACT-SHA256.txt`: integrity manifest of the tracked release artifacts (excluding itself).

## Installation (Windows PowerShell)

Use Python 3.10 or newer. The dependency ranges are those of the original project, not a frozen environment lock. Do not install into the original research environment.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[test,real,api]"
.\.venv\Scripts\python.exe -m pytest -q
```

Run experiments into a new output directory or a disposable clone to preserve the archived results. Inspect third-party code before execution and use an isolated research environment.

## External inputs

Obtain the official UNSW-NB15 training and testing CSVs from the UNSW Canberra Cyber dataset distribution, respecting its terms. Store them locally as `data/UNSW_NB15_training-set.csv` and `data/UNSW_NB15_testing-set.csv`. The original upstream trained model was unavailable; experiments use local proxy models. Serialized models and copied candidate source are omitted; the corresponding experiment generates its local artifacts.

The third-party repository is `https://github.com/Sukulli/Network-Anomaly-Detector`. The pinned source revision is `668ae8a83a3c674e0b0019ae48e676951557b4ee`. Existing acquisition functions verify the expected Git blob identities. The history experiment downloads 12 pinned commit archives and verifies their contents; historical source archives are not redistributed here. Network access and upstream availability are required for fresh acquisition. No offline reproduction is promised.

```powershell
.\.venv\Scripts\python.exe -m experiments.benchmark reruns/synthetic
.\.venv\Scripts\python.exe -m experiments.parameter_updates reruns/parameter
.\.venv\Scripts\python.exe -m experiments.upstream_release_gate --output reruns/release_gate
.\.venv\Scripts\python.exe -m experiments.compositional_certificate_campaign --output reruns/compositional
.\.venv\Scripts\python.exe -m experiments.independent_history_audit --cache results/upstream_commit_cache --output reruns/history
.\.venv\Scripts\python.exe -m experiments.decisive_obligation_transfer --cache results/upstream_commit_cache --output reruns/transfer
.\.venv\Scripts\python.exe -m experiments.measured_release_campaign --source-dir upstream/network-anomaly-detector-pinned --train data/UNSW_NB15_training-set.csv --test data/UNSW_NB15_testing-set.csv --output reruns/measured
```

## Principal archived results

| Campaign | Archived evidence | Result |
|---|---|---|
| Synthetic reference-set benchmark | `results/summary.json`, `results/updates.csv` | 240 updates, 3,600 anchors, zero oracle disagreements, 288,000 scored rows |
| HTTP release gate | `results/release_gate_audit/` | 130 requests, 7 failing variants rejected out of 10 |
| Source preservation | `results/source_certificate_audit_phase2/`, `results/compositional_certificate/` | 3/6/9 certified, 5 witnesses, 6 unresolved |
| Measured evidence | `results/measured_release/` | 140 decisions: 26 reused, 2 invalidated, 112 not approved |
| Upstream history | `results/independent_history/` | 12 commits, 11 transitions |
| Scoped HTTP transfer | `results/decisive_obligation_transfer/` | 24 decisions, 8/4/0 reuse comparison, zero observed unsafe reuse |

The results concern finite tested obligations and explicitly supported preservation rules. No universal security guarantee is claimed. The supplementary timing campaign reports implementation-specific computational advantages and measured trade-offs against full reassessment. Archived local paths are provenance, not portable execution settings. Two exception messages have their local account name redacted; no verdict or count was changed. Original hashes are recorded in the provenance inventory.

## Integrity

From the repository root, run `python verify_artifacts.py` before running experiments. New files created during reproduction are not part of the frozen manifest. The manifest verifies listed files, not experimental correctness or authenticity of the publisher.

## License and release status

The original ModelGuard implementation is distributed under the MIT License (see LICENSE). Third-party software, datasets, and associated materials remain subject to their respective license and usage terms.


## Revised research artifact: v1.1.0

This version accompanies the revised ModelGuard manuscript.

The original v1.0.0 research artifact remains preserved.
The research artifact version is distinct from the internal
Python implementation version, which remains 1.5.0.

Version-specific research release:

https://github.com/wisamalwashYildiz/ModelGuard/releases/tag/v1.1.0

### Supplementary experimental evidence

| Campaign | Location | Principal result |
|---|---|---|
| Dependency inventory and robustness | `configs/revision_v16/r1_c3/`, `results/revision_v16/r1_c3/` | 1,932 comparative decisions across 28 case-obligation combinations |
| Cross-application semantic transfer | `results/revision_v16/r1_c4/` | 66 of 168 conditional reuse decisions; 1,176 comparative policy decisions |
| Operational cost analysis | `results/revision_v16/r1_c6/` | 576 parameter combinations and 2,304 scenario-policy evaluations |
| Restricted checker validation | `results/revision_v16/r1_c7/` | 25 focused tests and 605 finite expression-input comparisons |
| IDS semantic evidence transfer | `research/revision/R2C5/` | 60 of 108 case-criterion combinations retain evidence |
| Change-impact comparison | `research/revision/R2C6/` | Eight policies and 864 comparative IDS decisions |
| Computational overhead | `research/revision/R2C7/` | 378 timing records and 3,738 measured HTTP requests |
| Authenticated evidence lifecycle | `research/revision/R2C8/` | 16 lifecycle scenarios and 70 HTTP requests per complete platform execution |

The experimental campaigns retain their individual assessment
boundaries. Comparative policy decisions are not independent
behavioral observations. Operational-cost projections are
distinguished from measured computational costs.

The measured IDS campaign reduced median executable
assessment time by 58.66% relative to full reassessment.
Median combined phase time was 27.14% lower than the
implemented method-level comparator and 3.89% higher
than full reassessment under the measured conditions.

### Additional application provenance

PhishGuard:
- Repository: https://github.com/rahulkp-ai/phishguard
- Reference revision: `6346e3d05410414d953698ed5738c9d6b7ca1c2c`
- Framework: Flask
- Recorded upstream license: MIT

MLflow:
- Repository: https://github.com/mlflow/mlflow
- Reference revision: `cfa1baec18f85ca415b6c073e5aa48848ca89f26`
- Framework: FastAPI
- Recorded upstream license: Apache-2.0

The application registry, historical revision identifiers,
dependency inventories, and qualification records are
provided under `configs/revision_v16/r1_c4/`.

### Supplementary research packages

The R2C5 through R2C8 directories contain the archived
experiment packages and corresponding experimental results.

Verify package integrity before extraction. Extract each
experiment package into a separate disposable workspace,
inspect its README and execution scripts, and follow its
documented environment and input requirements.

Do not execute unreviewed third-party code or deserialize
untrusted model artifacts.

Preserve the archived outputs when performing fresh
experiments. Store reproduction outputs separately.

### Validation

The root regression suite contains 403 tests.

The historical validation progression includes successful
runs of 342, 347, 352, 358, 372, 378, and 403 tests.

The supplementary experiment packages have separate
validation procedures. Their focused tests must not be
automatically added to the root regression count.

The final root regression report is provided under
`research/release-v1.1.0/`.

### Release provenance

`RELEASE-PROVENANCE.json` preserves the original artifact
curation and provenance records.

`REVISION-PROVENANCE.json` records the revised artifact
preparation, parent research commit, validation outcome,
and supplementary archive fingerprints.

`ARTIFACT-SHA256.txt` covers the tracked release files,
excluding the manifest itself.

The annotated release tag identifies the final release
commit without introducing circular commit-hash references.


### Third-party attribution and publication provenance

The supplementary IDS archives retain the experimental
application-source copies and controlled transformations.

The original upstream MIT license and copyright notice
are provided in `third-party-licenses/` and within the
seven affected supplementary archives.

The original experimental archive members and their
internal manifests are preserved byte-for-byte.
The added attribution files are publication additions.
Original and publication archive fingerprints are recorded
in `PUBLICATION-PROVENANCE.json`.

One machine-local account identifier was anonymized
in an execution log. Its corresponding integrity record
was updated without changing numerical observations
or experimental verdicts.

The R2C5, R2C7 and R2C8 experiment packages include
a deterministic ProbeModel testing fixture. This fixture
is distinct from the locally fitted statistical models
used in other experimental campaigns.
