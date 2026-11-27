# Exact threshold-only evidence reuse: proof and limits

Fix a trusted labeled anchor set A={(x_i,y_i)} with y_i in {0,1}, fixed model, preprocessor,
scoring code, and runtime semantics. Let s_i be the exact deterministic probability score
for x_i. For any finite threshold tau in [0,1], the predicted label is 1[s_i >= tau].

For normal anchors S_0 and attack anchors S_1, sorted ascending, the false-positive and
true-positive counts are respectively |S_0|-lower_bound(S_0,tau) and
|S_1|-lower_bound(S_1,tau), with the standard lower_bound returning the first index
whose element is >= tau. These are identical to rescoring the same x_i using the same
unchanged model and comparing all scores against tau. Therefore attack recall and
false-positive rate are exact for this fixed set and behavior. The proof requires that
score generation is unchanged and all previously computed scores are retained faithfully.

This is a trivial consequence of sorted arrays, NOT a new scientific theorem. Complexity
per threshold check is O(log |A|) after O(|A| log |A|) preprocessing, versus O(|A|) score
comparisons (in addition to any model inference) for a full reference-set recheck.

**Not guaranteed:** correctness on unseen traffic; statistical validity of threshold
selection on the test set; binding to malicious runtime code that lies about itself;
proofs for a changed preprocessor, changed trained weights, changed risk meaning,
or mutable state; verification of parser semantics; formal verification over all possible
network flows. For changed dependencies we deliberately rescore rather than claiming
incremental proof reuse.
