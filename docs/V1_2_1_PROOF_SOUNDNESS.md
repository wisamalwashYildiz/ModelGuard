# ModelGuard v1.2.1 — Semantic certificate soundness audit

## Reason for emergency correction

v1.2 relied on evaluating pure decision expressions under the three exhaustive *score–threshold orderings* (score < threshold, score == threshold, score > threshold). The old AST vocabulary allowlist did not ensure that candidate expressions depended **only** on this ordering. For example:

```python
prediction = int(attack_probability >= self.threshold or not bool(attack_probability))
```

At each representative positive score used by v1.2, this equals `int(attack_probability >= self.threshold)`. At score `0.0`, threshold `0.5`, it returns `1` rather than `0`. The v1.2 signature procedure therefore could mistakenly issue a semantic-equivalence certificate for an inequivalent candidate. This is a **proof soundness defect** rather than just missing test coverage.

## Repair

`modelguard.semantic_certificate._typed_region_expr` now recursively types and rejects unrecognized syntax *before* any representative evaluation. The only numeric primitive comparisons are score versus threshold, in either order, and local binary prediction versus literal 0/1. Pure logic, safe conversion of already-boolean/bit values and if-expressions are admitted. In particular: no `bool(score)`, `int(score)`, `bool(threshold)`, comparison with a literal score boundary, score versus prediction, arithmetic, external calls, or arbitrary attributes.

Structural sealing of all unchanged code from v1.2 remains mandatory. The corrected grammar is strictly more conservative and does not infer equivalence of arbitrary Python or numerical programs. In its supported grammar, the output of each primitive is invariant within the three ordering regions; closure under allowed pure operations gives invariance for the full expressions.

## Validation

- New adversarial tests cover extra numeric regions, score truthiness, threshold truthiness, and numeric coercion.
- All original v1.2 equivalence rewrites and counterexamples remain supported.
- Local full test suite: **213 passed**.
- The authentic pinned upstream rerun remains to be performed on Windows.

## Mandatory handling of historical results

Treat all previous v1.2 semantic certificates as **potentially unsound and requiring re-evaluation**. Prior `REVIEW_REQUIRED` and witnessed differences remain observations, but previously certified source pairs must be rerun using v1.2.1. Do not describe finite application tests or conditional relative certificates as guarantees of future IDS detection quality.

## Novelty positioning

This is a safety correction, **not** a new contribution. Prior published incremental verification with summary reuse and repair includes Asadi et al., *SMT-based verification of program changes through summary repair*, *Formal Methods in System Design*, 2023, DOI: 10.1007/s10703-023-00423-0. Claiming source-level proof reuse as new would be misleading. The outstanding research objective is a rigorously defined, cross-component, security-policy-sensitive proof transfer and invalidation technique benchmarked against credible program verifiers and tested on nontrivial real release histories.
