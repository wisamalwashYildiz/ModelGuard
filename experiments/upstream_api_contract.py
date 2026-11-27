"""Pinned third-party source, real HTTP/API contract audit using UNSW-NB15.

A local experiment: downloads a fixed upstream commit, verifies Git blob SHAs,
trains a local lightweight proxy pipeline on official UNSW train rows, and
runs the unmodified upstream FastAPI /predict endpoint via TestClient.

A proxy is NOT the upstream pretrained model (not distributed by repository).
Never run downloaded untrusted source against privileged credentials.
"""
from __future__ import annotations
import argparse
from contextlib import contextmanager
from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import sys
import tempfile
import zipfile
from urllib.request import Request, urlopen
import numpy as np

COMMIT = '668ae8a83a3c674e0b0019ae48e676951557b4ee'
REPOSITORY = 'Sukulli/Network-Anomaly-Detector'
# SHA-1 of Git blobs for a fixed, independently inspected upstream revision.
PINNED = {
    'app/inference.py':'dbadf92dcb599c299571c702e45fddb1ad3cd5ea',
    'app/schemas.py':'e2b26f7ca5eb0cf8e3aa84b45e508550d5b084a9',
    'app/main.py':'8c403566d5d6678a2f00ada4e420905e4e804a16',
    'app/monitoring.py':'236985c0a64285ef072a7a75621b101f11054fd9',
}


def git_blob_sha(data: bytes) -> str:
    return sha1(b'blob ' + str(len(data)).encode('ascii') + b'\0' + data).hexdigest()


def verify_source(root: Path) -> dict[str,str]:
    hashes={}
    for path, expected in PINNED.items():
        content=(root/path).read_bytes()
        actual=git_blob_sha(content)
        if actual != expected:
            raise ValueError(f'Unrecognized upstream source {path}: got Git SHA {actual}, expected {expected}')
        hashes[path]=actual
    return hashes


def extract_pinned_zip(archive: bytes, target: Path) -> Path:
    # Extract only those source files we pin; no arbitrary archive paths.
    target.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(__import__('io').BytesIO(archive)) as z:
        paths={item.filename: item for item in z.infolist() if not item.is_dir()}
        for relative in PINNED:
            matches=[key for key in paths if key.endswith('/'+relative)]
            if len(matches)!=1:
                raise ValueError(f'Expected one upstream file {relative}, got {len(matches)}')
            dst=target/relative
            dst.parent.mkdir(parents=True,exist_ok=True)
            dst.write_bytes(z.read(paths[matches[0]]))
    (target/'app/__init__.py').touch(exist_ok=True)
    verify_source(target)
    return target


def download_pinned_files(target: Path) -> dict[str,str]:
    """Fetch only the four relevant source files and verify before writing."""
    blobs={}
    for rel, expected in PINNED.items():
        url=f'https://raw.githubusercontent.com/{REPOSITORY}/{COMMIT}/{rel}'
        req=Request(url, headers={'User-Agent':'ModelGuard-Research/0.9'})
        with urlopen(req,timeout=30) as resp:
            content=resp.read(100_001)
        if len(content)>100_000 or git_blob_sha(content)!=expected:
            raise ValueError(f'Source identity validation failed for {rel}')
        blobs[rel]=content
    for rel,content in blobs.items():
        dest=target/rel;dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes(content)
    (target/'app/__init__.py').touch(exist_ok=True)
    return verify_source(target)


def obtain_upstream(target: Path, offline: bool=False) -> dict[str,str]:
    if all((target/p).is_file() for p in PINNED):
        return verify_source(target)
    if offline:
        raise FileNotFoundError('Offline mode requires a previously downloaded pinned source snapshot')
    try:
        return download_pinned_files(target)
    except Exception:
        # Some enterprise networks block raw.githubusercontent.com but allow
        # GitHub archives; try the fallback after validating every file.
        pass
    links=(f'https://codeload.github.com/{REPOSITORY}/zip/{COMMIT}',
           f'https://github.com/{REPOSITORY}/archive/{COMMIT}.zip')
    errors=[]
    for url in links:
        try:
            req=Request(url, headers={'User-Agent':'ModelGuard-Research/0.9'})
            with urlopen(req, timeout=50) as resp:
                archive=resp.read(3_000_000)
            if len(archive)>2_900_000:
                raise ValueError('source archive unexpectedly large')
            extract_pinned_zip(archive,target)
            return verify_source(target)
        except Exception as exc:
            errors.append(f'{type(exc).__name__}: {exc}')
    raise RuntimeError('Unable to download pinned upstream source. '+ '; '.join(errors))


@contextmanager
def upstream_import_context(source_dir:Path):
    # Real upstream app is imported, no derivative reimplementation used.
    for name in list(sys.modules):
        if name=='app' or name.startswith('app.'):
            raise RuntimeError('An unrelated app module is already imported; run via fresh Python process')
    sys.path.insert(0,str(source_dir.resolve()))
    try:
        yield
    finally:
        sys.path.remove(str(source_dir.resolve()))
        for name in list(sys.modules):
            if name=='app' or name.startswith('app.'):
                del sys.modules[name]


def stratified_partition_sample(frame, n: int, seed: int):
    """Deterministic proportional stratification of an immutable partition.

    Returns exactly n rows; requires at least two samples per class where
    possible, a valid binary label column, and a nonoverlapping train/test
    split supplied by the caller. This is NOT a new train/test division.
    """
    import pandas as pd
    if 'label' not in frame.columns:
        raise ValueError('Missing UNSW-NB15 binary label field')
    label=pd.to_numeric(frame['label'],errors='raise')
    observed=set(label.unique().tolist())
    if observed!={0,1}:
        raise ValueError(f'Expected binary UNSW-NB15 labels 0/1, got {observed}')
    if n<2 or n>len(frame):
        raise ValueError(f'Sample size must be in [2, {len(frame)}]')
    classes=[frame.loc[label==k] for k in (0,1)]
    target0=int(round(n*len(classes[0])/len(frame)))
    # Neither class may be silently excluded; preserve proportionality
    # within the feasible count range, even for heavily imbalanced data.
    low=max(1,n-len(classes[1]))
    high=min(len(classes[0]),n-1)
    if low>high:
        raise ValueError('Cannot include both classes at requested sample size')
    target0=min(max(target0,low),high)
    target1=n-target0
    picked=pd.concat([
        classes[0].sample(n=target0,random_state=seed),
        classes[1].sample(n=target1,random_state=seed+1),
    ],axis=0)
    return picked.sample(frac=1,random_state=seed+2).reset_index(drop=True)


def train_proxy(train_file:Path, test_file:Path, train_rows:int, test_rows:int, seed:int):
    import pandas as pd
    from sklearn.compose import ColumnTransformer
    from sklearn.preprocessing import StandardScaler, OneHotEncoder
    from sklearn.impute import SimpleImputer
    from sklearn.pipeline import Pipeline
    from sklearn.linear_model import LogisticRegression
    if train_file.resolve()==test_file.resolve(): raise ValueError('train/test paths must be different')
    if not train_file.is_file() or not test_file.is_file():raise FileNotFoundError('official train/test CSVs missing')
    # Official UNSW-NB15 partitions are ordered by label in some distributions.
    # Sampling the *first* N records can silently select only one class.
    # Select from the FULL, original train and test partitions independently,
    # with a fixed seed and class-proportional stratification. Never mix splits.
    train_full=pd.read_csv(train_file, low_memory=False)
    test_full=pd.read_csv(test_file, low_memory=False)
    tr=stratified_partition_sample(train_full,train_rows,seed)
    te=stratified_partition_sample(test_full,test_rows,seed+1)
    ignore={'id','label','attack_cat'}
    cols=[c for c in tr.columns if c not in ignore]
    if len(cols)!=42 or any(c not in te.columns for c in cols):
        raise ValueError('Expected original 42-feature UNSW-NB15 schema')
    y=pd.to_numeric(tr['label'],errors='raise').to_numpy(dtype='int8')
    cat=[c for c in ('proto','service','state') if c in cols]
    nums=[c for c in cols if c not in cat]
    if len(cat)!=3 or len(nums)!=39:raise ValueError('Unexpected schema / categorical features')
    for d in (tr,te):
        for c in nums:
            d[c]=pd.to_numeric(d[c],errors='coerce').replace([np.inf,-np.inf],np.nan).fillna(0)
        for c in cat:d[c]=d[c].fillna('-').astype(str)
    prep=ColumnTransformer([
        ('numeric',Pipeline([('fill',SimpleImputer(strategy='median')),('scale',StandardScaler())]),nums),
        ('categorical',OneHotEncoder(handle_unknown='ignore'),cat)
    ])
    model=Pipeline([('preprocess',prep),('classifier',LogisticRegression(max_iter=250,random_state=seed))])
    model.fit(tr[cols],y)
    return model,tr,te,cols,nums,cat


def audit(train:str,test:str,output:str,*,source_dir:str='upstream/network-anomaly-detector-pinned',
          train_rows:int=5000, test_rows:int=120, seed:int=1701, offline:bool=False)->dict:
    from joblib import dump
    from fastapi.testclient import TestClient
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    source=Path(source_dir)
    pinned=obtain_upstream(source,offline)
    model,tr,te,columns,nums,cat=train_proxy(Path(train),Path(test),train_rows,test_rows,seed)
    with tempfile.TemporaryDirectory(prefix='modelguard_upstream_') as td:
        td=Path(td)
        modelfile=td/'audit_model.joblib'; metafile=td/'metadata.json'
        dump(model,modelfile)
        metafile.write_text(json.dumps({'numeric_features':nums,'categorical_features':cat,
             'decision_threshold':0.55,'primary_model_display_name':'ModelGuard local proxy logistic regression',
             'dataset':'UNSW-NB15'}),encoding='utf-8')
        original=os.environ.get('NETSHIELD_THRESHOLD')
        results=[]
        try:
            with upstream_import_context(source):
                from app.inference import ModelService
                from app.main import create_app
                from app.schemas import PredictionRequest
                requests=[]
                for _,row in te.iterrows():
                    payload={key:row[key] for key in columns}
                    request=PredictionRequest.model_validate(payload)
                    requests.append(request.model_dump(mode='json'))
                for val in ('0.55','1.1','-0.1','NaN','Infinity'):
                    os.environ['NETSHIELD_THRESHOLD']=val
                    service=ModelService(model_path=modelfile,metadata_path=metafile)
                    api=create_app(service)
                    direct=[]; statuses=[]; api_predictions=[]
                    with TestClient(api,raise_server_exceptions=False) as client:
                        for payload in requests:
                            obj=PredictionRequest.model_validate(payload)
                            direct.append(service.predict(obj)['prediction'])
                            response=client.post('/predict',json=payload)
                            statuses.append(response.status_code)
                            api_predictions.append(response.json().get('prediction') if response.status_code==200 else None)
                    results.append({'threshold_text':val,'parsed_threshold':str(service.threshold),
                       'direct_normal':int(sum(v==0 for v in direct)),
                       'direct_attack':int(sum(v==1 for v in direct)),
                       'http_ok':int(sum(s==200 for s in statuses)),
                       'http_error':int(sum(s>=400 for s in statuses)),
                       'direct_vs_http_disagreements':int(sum(p is not None and p!=d for p,d in zip(api_predictions,direct)))})
        finally:
            if original is None:os.environ.pop('NETSHIELD_THRESHOLD',None)
            else:os.environ['NETSHIELD_THRESHOLD']=original
    by_threshold={r['threshold_text']:r for r in results}
    assert by_threshold['1.1']['direct_attack']==0
    assert by_threshold['-0.1']['direct_normal']==0
    assert by_threshold['0.55']['http_ok']==test_rows
    summary={'source_repository':REPOSITORY,'pinned_commit':COMMIT,'verified_source_git_blobs':pinned,
         'test_rows':len(te),'train_sample_rows':len(tr),
         'train_sample_class_counts':{str(k):int(v) for k,v in tr['label'].value_counts().sort_index().items()},
         'test_sample_class_counts':{str(k):int(v) for k,v in te['label'].value_counts().sort_index().items()},
         'data_source':'authentic official UNSW-NB15 CSV split; each original partition sampled proportionally by class using a fixed seed',
         'model':'locally trained 42-input sklearn logistic pipeline, not upstream published Random Forest artifact',
         'execution':'Unmodified pinned upstream ModelService and FastAPI /predict exercised in-process',
         'results':results,
         'limitations':['No vendor model binary was available; locally trained proxy pipeline was used',
          'Dataset records represent offline tabular flows, not real deployment requests',
          'Threshold mutation uses environment-variable injection under operator control',
          'The issue is ordinary missing configuration validation, not new vulnerability theory',
          'No Q1 originality claim']}
    (out/'upstream_api_summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    return summary


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--train',required=True);p.add_argument('--test',required=True)
    p.add_argument('--output',default='results/upstream_api')
    p.add_argument('--source-dir',default='upstream/network-anomaly-detector-pinned')
    p.add_argument('--train-rows',type=int,default=5000)
    p.add_argument('--test-rows',type=int,default=120)
    p.add_argument('--offline',action='store_true');a=p.parse_args()
    if a.train_rows<500 or not 1<=a.test_rows<=1000:p.error('train rows >=500; test rows 1..1000')
    print(json.dumps(audit(a.train,a.test,a.output,source_dir=a.source_dir,
             train_rows=a.train_rows,test_rows=a.test_rows,offline=a.offline),indent=2))
if __name__=='__main__':main()
