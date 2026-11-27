"""Regression for the real Windows failure: first 5000 UNSW train rows can share a label."""
import numpy as np
import pandas as pd
import pytest
from experiments.upstream_api_contract import stratified_partition_sample, train_proxy


def test_official_like_order_no_longer_creates_single_class():
    frame=pd.DataFrame({'label':[0]*5600+[1]*11934,'feat':np.arange(17534)})
    sample=stratified_partition_sample(frame,5000,1701)
    assert sample['label'].nunique()==2
    assert 1000<sum(sample['label']==0)<2000
    assert len(sample)==5000
    pd.testing.assert_frame_equal(sample,stratified_partition_sample(frame,5000,1701))


def test_test_partition_also_samples_both_classes():
    frame=pd.DataFrame({'label':[0]*3700+[1]*4533})
    s=stratified_partition_sample(frame,120,1702)
    assert len(s)==120 and set(s.label)=={0,1}


def test_invalid_label_distribution_fails_closed():
    with pytest.raises(ValueError,match='Expected binary'):
        stratified_partition_sample(pd.DataFrame({'label':[0]*500}),200,1701)


def test_train_proxy_succeeds_on_sorted_csv_fixture(tmp_path):
    # Faithful column counts and sorted class ordering; numbers are synthetic.
    rng=np.random.default_rng(1701)
    def make_csv(path,n0,n1):
        n=n0+n1
        payload={'id':range(1,n+1),'label':[0]*n0+[1]*n1,'attack_cat':['-']*n}
        for i in range(39):payload[f'numeric_{i}']=rng.normal(size=n)
        payload['proto']=['tcp']*n
        payload['service']=['-']*n
        payload['state']=['FIN']*n
        pd.DataFrame(payload).to_csv(path,index=False)
    train=tmp_path/'train.csv';test=tmp_path/'test.csv'
    make_csv(train,1200,1300);make_csv(test,100,100)
    model,tr,te,cols,nums,cats=train_proxy(train,test,500,40,1701)
    assert len(cols)==42 and len(nums)==39 and len(cats)==3
    assert set(tr.label)=={0,1} and set(te.label)=={0,1}
    probs=model.predict_proba(te[cols])
    assert probs.shape==(40,2)
