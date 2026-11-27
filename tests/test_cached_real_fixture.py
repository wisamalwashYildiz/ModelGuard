import pandas as pd
from experiments.unsw_cached_real import run

def test_official_split_runner_smoke(tmp_path):
    tr=tmp_path/'training.csv';te=tmp_path/'testing.csv'
    a=pd.DataFrame({'id':range(50),'dur':[0.1*i for i in range(50)],
                    'spkts':[i%5 for i in range(50)],'label':[i%2 for i in range(50)]})
    b=pd.DataFrame({'id':range(16),'dur':[0.15*i for i in range(16)],
                    'spkts':[i%4 for i in range(16)],'label':[i%2 for i in range(16)]})
    a.to_csv(tr,index=False);b.to_csv(te,index=False)
    summary=run(tr,te,tmp_path/'out',updates=6)
    assert summary['updates']==6
    assert summary['train_rows']==50
    assert all(m['errors_vs_optimized_full']==0 for m in summary['methods'].values())
