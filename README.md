# ModelGuard

Change-aware security-contract verification and evidence reuse for evolving intrusion detection systems.

Research artifact accompanying the manuscript by Wisam Makki Alwash, Belal Al-Khateeb, and Hasan Hüseyin Balık. This is a release candidate, not a claim of journal acceptance or production certification.

## Contents and scope

- `modelguard/`: research implementation (package version 1.5.0).
- `experiments/`: benchmark, source-checking, HTTP and evidence-transfer campaigns.
- `tests/`: validation tests; some require externally acquired inputs.
- `results/`: archived numerical evidence, including historical controls and reruns. Do not aggregate unlike campaigns.
- `docs/`: selected methodological notes, including the certificate soundness correction.
- `RELEASE-PROVENANCE.json`: original hashes, omissions, redactions and retained hashes for all 327 inventoried files.
- `ARTIFACT-SHA256.txt`: integrity manifest of this release candidate (excluding itself).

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

The results concern finite tested obligations and explicitly supported preservation rules. No universal security guarantee or measured end-to-end runtime advantage is claimed. Archived local paths are provenance, not portable execution settings. Two exception messages have their local account name redacted; no verdict or count was changed. Original hashes are recorded in the provenance inventory.

## Integrity

From the repository root, run `python verify_artifacts.py` before running experiments. New files created during reproduction are not part of the frozen manifest. The manifest verifies listed files, not experimental correctness or authenticity of the publisher.

## License and release status

Publication and licensing require author approval. No new license is granted by this candidate. Third-party source and dataset terms remain separate. Do not make the repository public until rights and privacy review are complete.
