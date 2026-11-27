from pathlib import Path
import numpy as np
import pytest
pd=pytest.importorskip('pandas')
from experiments.unsw_margin_real import run

def test_real_adapter_separates_official_splits(tmp_path):
    rng=np.random.default_rng(55)
    for name,n in [('train',160),('test',80)]:
        df=pd.DataFrame({'id':np.arange(n), 'f1':rng.normal(size=n),
                         'f2':rng.normal(size=n), 'proto':['tcp']*n,
                         'attack_cat':['-']*n,'label':np.arange(n)%2})
        df.to_csv(tmp_path/(name+'.csv'),index=False)
    summary=run(tmp_path/'train.csv',tmp_path/'test.csv',tmp_path/'result',updates=3)
    assert summary['train_rows']==160 and summary['test_rows']==80
    assert summary['numeric_features']==2
    assert all(v['errors_vs_full']==0 for v in summary['methods'].values())

def test_reject_same_train_test(tmp_path):
    f=tmp_path/'same.csv';f.write_text('label,a\n0,0\n1,1')
    with pytest.raises(ValueError):run(f,f,tmp_path/'out')
