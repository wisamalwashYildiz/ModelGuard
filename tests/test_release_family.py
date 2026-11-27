"""Release-family corrections: guarantee is conditional on independent audit data."""
import math
import numpy as np
import pytest
from modelguard.contracts import SecurityContract, Deployment
from modelguard.statistical import StatisticalContract, audit_threshold, dkw_epsilon
from modelguard.verifier import make_evidence


def evidence(n=200):
    x=np.arange(2*n).reshape(-1,1)
    y=np.r_[np.zeros(n,dtype=np.int8),np.ones(n,dtype=np.int8)]
    scores=np.r_[np.linspace(0.0, 0.2, n),np.linspace(0.8, 1.0, n)]
    return make_evidence('release-a',x,y,Deployment(0.5),lambda _:scores)


def test_family_bound_is_stronger_than_one_model():
    for n in (100,1000,10000):
        assert dkw_epsilon(n,.95,100)>dkw_epsilon(n,.95,1)
    assert dkw_epsilon(1000,.95,1)==pytest.approx(math.sqrt(math.log(80)/(2000)))


def test_audit_cannot_silently_ignore_model_search():
    ev=evidence(n=200)
    contract=SecurityContract(.87,.13,10,10)
    basic=audit_threshold(ev,.5,contract,StatisticalContract(.95,1))
    family=audit_threshold(ev,.5,contract,StatisticalContract(.95,10000))
    assert basic['audit_verdict']=='CERTIFIED_ON_IID_ASSUMPTIONS'
    assert family['audit_verdict']=='NOT_CERTIFIED'
    assert family['candidate_models']==10000
    assert family['lower_attack_recall']<basic['lower_attack_recall']


def test_invalid_family_count_fails_closed():
    for val in (0,-1,1.0,True):
        with pytest.raises(ValueError): StatisticalContract(.95,val).validate()
        with pytest.raises(ValueError): dkw_epsilon(100,.95,val)


def test_invalid_threshold_never_certified():
    ev=evidence()
    for threshold in (float('nan'),-0.1,1.2,float('inf')):
        assert audit_threshold(ev,threshold,SecurityContract(),StatisticalContract(.95,30))['audit_verdict']=='REJECT'
