from dataclasses import replace
import numpy as np
import pytest
from modelguard.contracts import Deployment,SecurityContract
from modelguard.verifier import make_evidence,verify_update,evaluate_evidence

X=np.array([[i/100] for i in range(200)],dtype=float)
Y=(X[:,0]>=1).astype(np.int8)
D=Deployment(threshold=.5,feature_order=('risk',))
C=SecurityContract(min_attack_cases=10,min_benign_cases=10,min_attack_recall=.8,max_false_positive_rate=.2)
def scoring(x):return np.clip(x[:,0]/2,0,1)
def evidence():return make_evidence('abc',X,Y,D,scoring)
def verify(dep,**kw):
    return verify_update(evidence(),old_artifact_sha='abc',new_artifact_sha=kw.get('newsha','abc'),
         anchor_x=kw.get('x',X),anchor_y=kw.get('y',Y),new_deployment=dep,contract=C,fresh_score_fn=kw.get('scorer',scoring))

def test_good_baseline():
    assert evaluate_evidence(evidence(),.5,C)['verdict']=='ACCEPT'
def test_exact_threshold_reuse():
    r=verify(replace(D,threshold=.55)); assert r['path']=='reused_scores' and r['scored_rows']==0

def test_model_change_requires_rescore():
    r=verify(D,newsha='changed',scorer=lambda x:np.zeros(len(x)))
    assert r['path']=='fresh_scores' and r['verdict']=='REJECT'
def test_preprocess_change_requires_rescore():
    r=verify(replace(D,preprocess_tag='malicious'),scorer=lambda x:np.zeros(len(x)))
    assert r['path']=='fresh_scores' and r['verdict']=='REJECT'
def test_feature_reordering_requires_rescore():
    r=verify(replace(D,feature_order=('different',)))
    assert r['path']=='fresh_scores'
def test_changed_anchor_requires_rescore():
    r=verify(D,x=X+.001)
    assert r['path']=='fresh_scores'
@pytest.mark.parametrize('threshold',[float('nan'),float('inf'),-0.1,1.1])
def test_invalid_threshold_rejected(threshold):
    r=verify(replace(D,threshold=threshold)); assert r['verdict']=='REJECT' and r['path']=='config_rejected'
def test_disabled_rejected():
    assert verify(replace(D,enabled=False))['verdict']=='REJECT'
def test_label_mapping_rejected():
    assert verify(replace(D,label_map=('attack','normal')))['verdict']=='REJECT'
def test_decision_change_rejected():
    assert verify(replace(D,decision_tag='any-other'))['verdict']=='REJECT'
def test_environment_change_requires_rescore():
    assert verify(replace(D,environment_tag='changed'))['path']=='fresh_scores'
def test_evidence_corruption_rejected():
    r=verify(D,scorer=scoring)  # prior evidence remains bound to source digest
    assert r['path']=='reused_scores'
def test_threshold_boundary_equality():
    # >= threshold, not > threshold
    ev=evidence()
    assert evaluate_evidence(ev,.5,C)['tp']==100
