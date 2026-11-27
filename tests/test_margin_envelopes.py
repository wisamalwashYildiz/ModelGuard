from copy import deepcopy
import numpy as np
import pytest
from modelguard.ids_adapter import create_local_ids
from modelguard.margin_envelopes import ambiguous_rows

@pytest.fixture(scope='module')
def data():
    model,x,y=create_local_ids(seed=42,n=800)
    z=model.named_steps['scale'].transform(x)
    c=model.named_steps['clf']
    logits=z@c.coef_[0]+c.intercept_[0]
    return model,x,z,logits

@pytest.mark.parametrize('k',[0,1,2,4,8,12])
@pytest.mark.parametrize('amplitude',[.00001,.02,.5,3.0])
def test_safe_predictions_match_full(data,k,amplitude):
    model,x,z,old=data
    rng=np.random.default_rng(int(100*k+amplitude*10000))
    new=deepcopy(model)
    c=model.named_steps['clf'];nc=new.named_steps['clf']
    nc.coef_ += rng.normal(size=nc.coef_.shape)*amplitude
    nc.intercept_ += rng.normal(size=nc.intercept_.shape)*amplitude
    dw=nc.coef_[0]-c.coef_[0];db=float(nc.intercept_[0]-c.intercept_[0])
    mask,certified,_=ambiguous_rows(old,z,dw,db,.5,top_k=k)
    old_dec=model.predict_proba(x)[:,1]>=.5
    new_dec=new.predict_proba(x)[:,1]>=.5
    assert np.array_equal(certified[~mask],new_dec[~mask])

def test_no_parameter_update_certifies_all(data):
    model,x,z,old=data
    mask,certified,_=ambiguous_rows(old,z,np.zeros(z.shape[1]),0,.5,top_k=4)
    assert mask.sum()==0

def test_nonfinite_is_rejected(data):
    _,_,z,old=data
    with pytest.raises(ValueError):ambiguous_rows(old,z,np.full(z.shape[1],np.nan),0,.5)

def test_threshold_edge_forces_rescore(data):
    _,_,z,old=data
    for t in (0,1):
        mask,certified,_=ambiguous_rows(old,z,np.zeros(z.shape[1]),0,t)
        assert mask.all()
