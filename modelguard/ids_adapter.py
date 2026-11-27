"""A real sklearn Pipeline-backed local IDS inference adapter.

Never deserialize a pickle/joblib supplied by an untrusted party. Training writes
our own artifacts; hash binding covers the locally trusted saved bytes.
"""
from pathlib import Path
import hashlib
import numpy as np
from sklearn.datasets import make_classification
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
import joblib

FEATURES=tuple(f'net_feature_{i}' for i in range(12))

def create_local_ids(seed=1701,n=9000):
    x,y=make_classification(n_samples=n,n_features=len(FEATURES),n_informative=8,
            n_redundant=2,weights=[0.7,0.3],class_sep=1.6,flip_y=0.015,random_state=seed)
    xa,xb,ya,yb=train_test_split(x,y,test_size=.4,stratify=y,random_state=seed)
    model=Pipeline([('scale',StandardScaler()),('clf',LogisticRegression(max_iter=500,random_state=seed))])
    model.fit(xa,ya)
    return model,np.asarray(xb),np.asarray(yb,dtype=np.int8)

def score(model,x):
    return model.predict_proba(x)[:,1]

def save_trusted_model(model,path):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    joblib.dump(model,path)
    return hashlib.sha256(path.read_bytes()).hexdigest()
