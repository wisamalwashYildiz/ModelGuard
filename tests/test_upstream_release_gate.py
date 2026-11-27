"""Regression fixtures are synthetic code, not a substitute for pinned source audit."""
import json
from pathlib import Path
import numpy as np
import pytest
from experiments.upstream_release_gate import (
    DeterministicProbeModel,replace_once,hardened_source,release_sources,
    audit_release,run)

INFERENCE='''from pathlib import Path
import os
import json
import joblib
import pandas as pd
from app.schemas import PredictionRequest
DEFAULT_THRESHOLD = 0.5
class ModelServiceError(RuntimeError):
    error_code = "model_service_error"
    status_code = 500
    def __init__(self,msg):
        super().__init__(msg)
        self.public_message=msg
class ModelLoadError(ModelServiceError):
    error_code = "model_load_failed"
    status_code = 503
class ModelNotLoadedError(ModelServiceError):
    error_code = "model_not_loaded"
    status_code = 503
class PredictionFailureError(ModelServiceError):
    error_code = "prediction_failed"
    status_code = 500
class ModelService:
    def __init__(self,model_path,metadata_path):
        self.model_path=model_path
        self.metadata_path=metadata_path
        self.model=None
        self.metadata={}
        self.threshold=DEFAULT_THRESHOLD
        self.feature_columns=[]
    def load(self):
        self.model=None
        self.metadata=json.loads(self.metadata_path.read_text())
        self.threshold=self._load_threshold()
        self.feature_columns=[*self.metadata.get("numeric_features",[]),*self.metadata.get("categorical_features",[])]
        if not self.model_path.exists():raise ModelLoadError("Missing model")
        self.model=joblib.load(self.model_path)
    def is_loaded(self):return self.model is not None
    def predict(self,payload:PredictionRequest):
        if not self.is_loaded():raise ModelNotLoadedError("Model unavailable")
        features = payload.model_dump()
        row=pd.DataFrame([{column: features[column] for column in self.feature_columns}])
        attack_probability=float(self.model.predict_proba(row)[0,1])
        prediction = int(attack_probability >= self.threshold)
        return {"prediction":prediction,
            "prediction_label": "attack" if prediction == 1 else "normal",
            "attack_probability": attack_probability,"threshold":self.threshold,
            "model_name":"probe"}
    def metadata_summary(self):
        return {"service_version": "0.1.0",}
    def _load_threshold(self):
        env_threshold = os.getenv("NETSHIELD_THRESHOLD")
        if env_threshold is not None:
            try:
                return float(env_threshold)
            except ValueError as exc:
                raise ModelLoadError("Invalid threshold") from exc
        return float(self.metadata.get("decision_threshold", DEFAULT_THRESHOLD))
'''
SCHEMAS='''from pydantic import BaseModel,ConfigDict,Field
class PredictionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid",json_schema_extra={"examples":[{}]})
'''
MAIN='''from contextlib import asynccontextmanager
from fastapi import FastAPI
from starlette.responses import JSONResponse
from app.inference import ModelServiceError
from app.schemas import PredictionRequest

def create_app(service):
    @asynccontextmanager
    async def lifespan(api):
        try:service.load()
        except ModelServiceError:pass
        yield
    api=FastAPI(lifespan=lifespan)
    @api.post("/predict")
    def predict(p:PredictionRequest):
        try:return service.predict(p)
        except ModelServiceError as exc:
            return JSONResponse({"error":exc.error_code},status_code=exc.status_code)
    return api
'''

def make_fixture(root):
    from experiments.upstream_release_gate import PINNED
    import ast
    base=INFERENCE
    for path in PINNED:
        f=root/path;f.parent.mkdir(parents=True,exist_ok=True)
        if path=='app/inference.py':f.write_text(base)
        elif path=='app/schemas.py':
            field_names=['dur','spkts','dpkts','sbytes','dbytes','rate','sttl','dttl','sload','dload',
              'sloss','dloss','sinpkt','dinpkt','sjit','djit','swin','stcpb','dtcpb','dwin',
              'tcprtt','synack','ackdat','smean','dmean','trans_depth','response_body_len',
              'ct_srv_src','ct_state_ttl','ct_dst_ltm','ct_src_dport_ltm','ct_dst_sport_ltm',
              'ct_dst_src_ltm','is_ftp_login','ct_ftp_cmd','ct_flw_http_mthd','ct_src_ltm',
              'ct_srv_dst','is_sm_ips_ports','proto','service','state']
            example={name:('-' if name in ('proto','service','state') else 0) for name in field_names}
            schema=SCHEMAS.replace('"examples":[{}]', '"examples":['+repr(example)+']')
            schema+='\n'.join('    '+name+(':str' if name in ('proto','service','state') else ':float') for name in field_names)+'\n'
            ast.parse(schema)
            f.write_text(schema)
        elif path=='app/main.py':f.write_text(MAIN)
        else:f.write_text('')
    (root/'app/__init__.py').touch()


def test_probe_three_scores():
    import pandas as pd
    model=DeterministicProbeModel()
    assert model.predict_proba(pd.DataFrame({'sbytes':[100,500,900]}))[:,1].tolist()==[0.2,0.6,0.8]


def test_mutations_have_deterministic_names(tmp_path):
    make_fixture(tmp_path)
    variants=release_sources(tmp_path)
    assert len(variants)==10
    for files in variants.values():
        for path,code in files.items():
            if path!='app/monitoring.py':__import__('ast').parse(code)


def test_anchor_fail_closed():
    with pytest.raises(ValueError,match='exactly one'):
        replace_once('x=1','does-not-exist','x')


def test_local_app_release_campaign(tmp_path,monkeypatch):
    import experiments.upstream_release_gate as module
    make_fixture(tmp_path/'original')
    monkeypatch.setattr(module,'obtain_upstream',lambda root,offline:{'fixture':'synthetic'})
    output=tmp_path/'results'
    result=run(str(tmp_path/'original'),str(output),offline=True)
    assert result['release_variants']==10
    accepted={name for name,value in result['release_verdicts'].items() if value=='ACCEPT'}
    assert accepted=={'hardened','harmless_comment','harmless_metadata'}
    assert result['model_only_unsafe_approvals']==7
    assert result['hash_only_safe_rejections']==3
    summary=json.loads((output/'release_gate_summary.json').read_text())
    assert all(r['model_only_control']=='ACCEPT' for r in summary['results'])
