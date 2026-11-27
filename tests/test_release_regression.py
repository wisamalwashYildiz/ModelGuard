import numpy as np
import pytest
from modelguard.release_semantics import Release
from modelguard.release_regression import RegressionContract,baseline_reference,verify_regression
from experiments.deployment_regression import campaign

def fixture():
    z=np.r_[np.full((50,2),-1.),np.full((50,2),1.)]
    y=np.r_[np.zeros(50,dtype=int),np.ones(50,dtype=int)]
    return z,np.ones(2),0.,y

def test_unchanged_passes_even_if_absolute_contract_fails():
    z,w,b,y=fixture();ref=baseline_reference(z,w,b,y)
    assert verify_regression(z,w,b,y,Release(),ref)['verdict']=='PASS_RELATIVE_NONREGRESSION'

def test_invalid_threshold_rejected():
    z,w,b,y=fixture();ref=baseline_reference(z,w,b,y)
    assert verify_regression(z,w,b,y,Release(threshold=float('nan')),ref)['reason']=='INVALID_THRESHOLD'

def test_degraded_recall_rejected():
    z,w,b,y=fixture();ref=baseline_reference(z,w,b,y)
    assert verify_regression(z,w,b,y,Release(threshold=1),ref)['reason']=='RECALL_REGRESSION'

def test_increased_false_positive_rejected():
    z,w,b,y=fixture();ref=baseline_reference(z,w,b,y)
    assert verify_regression(z,w,b,y,Release(threshold=0),ref)['reason']=='FPR_REGRESSION'

def test_semantic_error_rejected_independently_of_metrics():
    z,w,b,y=fixture();ref=baseline_reference(z,w,b,y)
    assert verify_regression(z,w,b,y,Release(fail_closed=False),ref)['reason']=='FAIL_CLOSED_CONTRACT_VIOLATED'

def test_invalid_tolerances():
    with pytest.raises(ValueError):RegressionContract(max_recall_drop=-.1)

def test_no_positive_class():
    z,w,b,y=fixture()
    with pytest.raises(ValueError):baseline_reference(z,w,b,np.zeros_like(y))

def test_campaign_has_distinct_absolute_relative_fields(tmp_path):
    z,w,b,y=fixture()
    s=campaign(z,w,b,y,tmp_path,origin='CI')
    assert s['unchanged_relative_verdict']=='PASS_RELATIVE_NONREGRESSION'
    assert s['relative_rejected']>=3
    assert (tmp_path/'deployment_regression_releases.csv').exists()
