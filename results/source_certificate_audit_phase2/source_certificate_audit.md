# Source-certificate campaign audit

Pinned commit: `668ae8a83a3c674e0b0019ae48e676951557b4ee`

Reconstructed all 20 source variants offline, verified source blobs, and matched stored checker outcomes.

| Metric | Verified |
|---|---:|
| variants | 20 |
| syntactic_certified | 3 |
| semantic_certified | 6 |
| compositional_certified | 9 |
| counterexamples | 5 |
| review_required | 6 |

Certified changed variants: **8** (plus unchanged reference).

## Unresolved checker-reason categories

- changed_or_unsealed_source_dependency: 5
- unsupported_feature_or_decision_grammar: 1

Witnesses were validated against the restricted three-way decision signature.

**Not demonstrated:** HTTP reachability of semantic witnesses; correctness of arbitrary modified Python; classification of all environmental faults.
