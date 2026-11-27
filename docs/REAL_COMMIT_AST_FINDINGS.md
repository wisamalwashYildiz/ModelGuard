# ModelGuard v1.5 — Frozen-literature, genuine-commit AST validation

This add-on does not modify the ModelGuard v1.5 algorithm or introduce any new publications.

## Scope

The 12 exact historical GitHub commits produce 11 consecutive transitions. Nine
transitions preserve four tracked application files byte for byte. The other two
change application source code.

The code-quality transition `46f61c1c...` -> `6b361f1d...` changes the
formatting of `app/inference.py` and `app/monitoring.py`. The GitHub diff
shows a multiline `pd.DataFrame` reformat and removed blank lines. Both
modules therefore have identical Python ASTs despite different source hashes.
This *does not* establish end-to-end equivalence: the same transition modifies
`pyproject.toml`, `requirements-dev.txt`, and multiple `src/` scripts, among
other files. Effective dependency equivalence remains unverified.

The other source-changing transition `d75e2857...` -> `847cfc34...`
modifies inference, HTTP route, schema and monitoring logic and must remain
`REVIEW_REQUIRED` for security claims.

## Verification

The runner loads the exact snapshots already downloaded and Git-blob-verified
by `experiments.independent_history_audit`. It runs `verified_snapshot` again,
checks the SHA-256 of the two original module bytes, and compares Python
`ast.dump` representations of changed core source. This is a syntactic AST
check, NOT a new theorem or complete verification of runtime behavior.

Run `Run_ModelGuard_Real_Commit_AST.ps1` after the successful independent
history campaign. No network download is needed when cache is intact.

Do not count results as **security assurance** without separately approved
baseline contracts, complete dependency trust, and execution assumptions.
