import numpy as np
import pytest
from modelguard.cached_margin import CachedMarginVerifier

@pytest.mark.parametrize('seed',range(9))
@pytest.mark.parametrize('intensity',[0,1e-7,1e-2,0.5,5,50])
def test_bound_and_sparse_agree_with_exact_full(seed,intensity):
    r=np.random.default_rng(seed)
    z=r.normal(size=(250,13))
    w=r.normal(size=13)
    b=float(r.normal())
    v=CachedMarginVerifier(z,w,b)
    dw=r.normal(size=13)*intensity
    if seed%2:dw[3:]=0
    nw=w+dw;nb=b+float(r.normal()*intensity)
    full=v.full(nw,nb)
    for check in (v.global_envelope,v.sparse_delta):
        got=check(nw,nb)
        assert np.array_equal(got.labels,full.labels)
        assert got.rescored<=len(z)
        assert got.flips==full.flips

def test_new_flipped_label_not_old():
    z=np.array([[10.0],[-10.0]])
    v=CachedMarginVerifier(z,[0.1],0)
    got=v.global_envelope([-0.1],0)
    assert np.array_equal(got.labels,v.full([-0.1],0).labels)
    assert not np.array_equal(got.labels,v.old_labels)

def test_immutable_cache():
    z=np.ones((3,2));w=np.ones(2)
    v=CachedMarginVerifier(z,w,0)
    z[:]=99;w[:]=99
    assert v.z[0,0]==1 and v.old_weights[0]==1
    with pytest.raises(ValueError):v.z[0,0]=5

def test_fail_closed_invalid():
    v=CachedMarginVerifier(np.zeros((2,3)),np.zeros(3),0)
    for wrong in ([1,2],[1,float('nan'),2]):
        with pytest.raises(ValueError):v.global_envelope(wrong,0)
    with pytest.raises(ValueError):CachedMarginVerifier(np.ones((2,3)),np.ones(3),0,threshold=1.2)
    with pytest.raises(ValueError):v.sparse_delta(np.zeros(3),0,zero_tolerance=1e-4)

def test_boundary_uses_direct_new_logit():
    z=np.array([[0.0],[1.0],[-1.0]])
    v=CachedMarginVerifier(z,[0],0,guard=1e-7)
    got=v.sparse_delta([0.0],0)
    assert np.array_equal(got.labels,v.full([0.0],0).labels)
    assert got.rescored>=1
