# Release-gate cross-classification audit

Pinned upstream revision: `668ae8a83a3c674e0b0019ae48e676951557b4ee`
Source/mutation verified: **yes**
This audit reconstructs the original stored results; it does not rerun HTTP.

| Gate | Safe approvals | Unsafe approvals | Correct rejections | Unnecessary rejections |
|---|---:|---:|---:|---:|
| security_contract_gate | 3 | 0 | 7 | 0 |
| model_identity_only | 3 | 7 | 0 | 0 |
| source_hash_only | 0 | 1 | 6 | 3 |

## Interpretation
The source-hash-only policy approved the failing original upstream release and rejected the three passing changes. All seven failing variants were rejected by the security-contract gate under its finite HTTP oracle.

## Scope
- Security gate is the finite HTTP probe oracle, not universal application correctness.
- Same stored records are used to derive all baseline confusion matrices.
- Source verification checks Git blobs and controlled mutations but does not rerun HTTP.
- All variants use a deterministic proxy rather than the original trained model.
