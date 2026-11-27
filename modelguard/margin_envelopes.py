"""Conservative margin envelopes for trusted binary logistic model updates.

For z=standardize(x), the updated logit is l' = l + dw*z + db.
An envelope for the update is c +/- R where c includes the k largest |dw|
coordinates evaluated directly, and R bounds the remaining coordinates.
R = max_remaining |dw| * sum_remaining |z|.
A row can be assigned its NEW classification if its entire updated-logit
interval lies strictly to one side of the decision threshold. This updated
classification can differ from the old one. This is standard
interval/Holder reasoning, NOT a novel verification theorem.

The function returns a conservative MASK of rows requiring actual rescoring
and the certified updated labels for the other rows.
No claim is made about unseen inputs or out-of-distribution behavior.
"""
import numpy as np


def ambiguous_rows(old_logits, z, delta_w, delta_b, threshold, *, top_k=0, guard=1e-7):
    z=np.asarray(z, dtype=np.float64)
    old=np.asarray(old_logits, dtype=np.float64)
    dw=np.asarray(delta_w, dtype=np.float64)
    if z.ndim != 2 or old.shape != (len(z),) or dw.shape != (z.shape[1],):
        raise ValueError('inconsistent parameter dimensions')
    if not all(np.all(np.isfinite(a)) for a in (z,old,dw)) or not np.isfinite(delta_b):
        raise ValueError('nonfinite inputs or parameters')
    if not (0 < threshold < 1):
        return np.ones(len(z),dtype=bool), np.zeros(len(z),dtype=bool),{'guaranteed':0,'evaluated_coordinates':0}
    if not isinstance(top_k,int) or top_k < 0 or top_k > z.shape[1]:
        raise ValueError('top_k outside supported range')
    order=np.argsort(-np.abs(dw),kind='stable')
    selected=order[:top_k]; remaining=order[top_k:]
    center=np.full(len(z),float(delta_b))
    if top_k:
        center += z[:,selected]@dw[selected]
    radius=np.zeros(len(z)) if len(remaining)==0 else np.max(np.abs(dw[remaining])) * np.sum(np.abs(z[:,remaining]),axis=1)
    # Conservative outward allowance for floating-point arithmetic.
    tol=guard*(1 + np.abs(old) + np.abs(center) + radius)
    threshold_logit=np.log(threshold/(1-threshold))
    low=old+center-radius-tol
    high=old+center+radius+tol
    safe=(low>threshold_logit)|(high<threshold_logit)
    return ~safe, low>threshold_logit, {'guaranteed':int(np.count_nonzero(safe)), 'evaluated_coordinates':int(len(z)*top_k)}
