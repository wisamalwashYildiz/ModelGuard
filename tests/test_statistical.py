import math
import numpy as np
import pytest
from modelguard.contracts import Deployment,SecurityContract
from modelguard.verifier import make_evidence
from modelguard.statistical import audit_threshold,dkw_epsilon,StatisticalContract,safe_threshold_intervals

def ev(n=5000):
    y=np.r_[np.zeros(n,dtype=np.int8),np.ones(n,dtype=np.int8)]
    x=np.arange(2*n).reshape(-1,1)
    s=np.r_[np.linspace(.01,.35,n),np.linspace(.65,.99,n)]
    return make_evidence('hash',x,y,Deployment(.5),lambda _x:s)

def test_ideal_separation_can_be_certified():
    e=ev();c=SecurityContract(.9,.1,10,10)
    a=audit_threshold(e,.5,c)
    assert a['audit_verdict']=='CERTIFIED_ON_IID_ASSUMPTIONS'
    assert a['lower_attack_recall']>.9 and a['upper_false_positive_rate']<.1

def test_small_sample_not_certified_even_when_empirically_perfect():
    e=ev(30);c=SecurityContract(.9,.1,10,10)
    a=audit_threshold(e,.5,c)
    assert a['verdict']=='ACCEPT' and a['audit_verdict']=='NOT_CERTIFIED'

def test_audit_boundary_and_finite_guards():
    e=ev()
    for value in (float('nan'),float('inf'),-0.1,1.1):
        assert audit_threshold(e,value,SecurityContract())['audit_verdict']=='REJECT'
    with pytest.raises(ValueError):StatisticalContract(1.0).validate()
    with pytest.raises(ValueError):dkw_epsilon(0,.95)

def test_thresholds_adaptively_selected_remain_covered():
    e=ev();c=SecurityContract(.9,.1,10,10)
    intervals=safe_threshold_intervals(e,c)
    assert intervals
    for a,b in intervals:
        assert audit_threshold(e,a,c)['audit_verdict']=='CERTIFIED_ON_IID_ASSUMPTIONS'
        assert audit_threshold(e,(a+b)/2,c)['audit_verdict']=='CERTIFIED_ON_IID_ASSUMPTIONS'

def test_worst_class_sample_size_controls_bound():
    assert dkw_epsilon(50,.95)>dkw_epsilon(500,.95)
    assert dkw_epsilon(500,.99)>dkw_epsilon(500,.95)
