from pathlib import Path
import pytest
from experiments.decisive_obligation_transfer import (
    CLAIMS,approval_from_measurement,observed_claims,transfer_decision,
    monitor_only_safe_rewrite,_mutate,_replace_exact,
)

GOOD={'startup':'STARTED','health_status':200,'health_model_loaded':False,
      'health_state':'degraded','predict_status':503,'predict_error':'model_not_loaded'}

def source_fixture(root:Path):
    for p in ('app/inference.py','app/main.py','app/schemas.py','app/monitoring.py'):
        f=root/p;f.parent.mkdir(parents=True,exist_ok=True)
        f.write_text('x = 1\n',encoding='utf8')
    (root/'app/monitoring.py').write_text('def monitoring_dashboard_response(model_health):\n    return "A"\n',encoding='utf8')

def both(tmp):
    a=tmp/'before';b=tmp/'after';source_fixture(a);source_fixture(b);return a,b

def test_actual_approval_is_explicit():
    a=approval_from_measurement(GOOD);assert a['approved'];assert not a['attested_by_third_party'];assert not a['universal_behavior_proof']

def test_approval_missing_error_is_withheld():
    a=dict(GOOD,predict_error='other');assert not approval_from_measurement(a)['approved']

def test_refuses_implied_success_for_failed_start():
    assert not all(observed_claims({'startup':'FAILED'}).values())

def test_identical_code_transfer(tmp_path):
    a,b=both(tmp_path)
    d=transfer_decision(a,b,dict.fromkeys(CLAIMS,True))
    assert d['route']=='REUSE_CONDITIONAL';assert len(d['claims'])==4

def test_function_body_only_transfer(tmp_path):
    a,b=both(tmp_path)
    (b/'app/monitoring.py').write_text('def monitoring_dashboard_response(model_health):\n    return "B"\n')
    assert monitor_only_safe_rewrite(a,b)
    assert transfer_decision(a,b,dict.fromkeys(CLAIMS,True))['route']=='REUSE_CONDITIONAL'

def test_monitor_top_level_change_forces_review(tmp_path):
    a,b=both(tmp_path)
    (b/'app/monitoring.py').write_text('evil = True\ndef monitoring_dashboard_response(model_health):\n    return "B"\n')
    assert transfer_decision(a,b,dict.fromkeys(CLAIMS,True))['route']=='REVALIDATE'

def test_monitor_function_signature_change_forces_review(tmp_path):
    a,b=both(tmp_path)
    (b/'app/monitoring.py').write_text('def monitoring_dashboard_response(model_health, other=None):\n    return "B"\n')
    assert not monitor_only_safe_rewrite(a,b)

def test_schema_change_forces_recheck(tmp_path):
    a,b=both(tmp_path);(b/'app/schemas.py').write_text('x=2\n')
    assert transfer_decision(a,b,dict.fromkeys(CLAIMS,True))['route']=='REVALIDATE'

def test_main_change_forces_recheck(tmp_path):
    a,b=both(tmp_path);(b/'app/main.py').write_text('x=2\n')
    assert transfer_decision(a,b,dict.fromkeys(CLAIMS,True))['route']=='REVALIDATE'

def test_inference_change_forces_recheck(tmp_path):
    a,b=both(tmp_path);(b/'app/inference.py').write_text('x=2\n')
    assert transfer_decision(a,b,dict.fromkeys(CLAIMS,True))['route']=='REVALIDATE'

def test_missing_approval_fails_closed(tmp_path):
    a,b=both(tmp_path)
    approved=dict.fromkeys(CLAIMS,True);approved['health_http_200']=False
    assert transfer_decision(a,b,approved)['route']=='REVALIDATE'

def test_missing_claim_fails_closed(tmp_path):
    a,b=both(tmp_path)
    assert transfer_decision(a,b,{'health_http_200':True})['route']=='REVALIDATE'

def test_missing_source_fails_closed(tmp_path):
    a,b=both(tmp_path);(b/'app/main.py').unlink()
    assert transfer_decision(a,b,dict.fromkeys(CLAIMS,True))['route']=='REVALIDATE'

def test_missing_provenance_fails_closed(tmp_path):
    a,b=both(tmp_path)
    assert transfer_decision(a,b,dict.fromkeys(CLAIMS,True),candidate_provenance=False)['route']=='REVALIDATE'

def test_side_effects_in_monitor_module_force_review(tmp_path):
    a,b=both(tmp_path)
    (b/'app/monitoring.py').write_text('def monitoring_dashboard_response(model_health):\n    return "A"\nprint("surprise")\n')
    assert transfer_decision(a,b,dict.fromkeys(CLAIMS,True))['route']=='REVALIDATE'

def test_function_decorator_change_forces_review(tmp_path):
    a,b=both(tmp_path)
    (b/'app/monitoring.py').write_text('@property\ndef monitoring_dashboard_response(model_health):\n    return "B"\n')
    assert transfer_decision(a,b,dict.fromkeys(CLAIMS,True))['route']=='REVALIDATE'

def test_exact_replacement_does_not_mutate_ambiguous_source(tmp_path):
    p=tmp_path/'code';p.write_text('abc abc')
    with pytest.raises(RuntimeError):_replace_exact(p,'abc','xyz')
    assert p.read_text()=='abc abc'

def test_campaign_end_to_end_with_explicit_synthetic_source_fixture(tmp_path,monkeypatch):
    """Exercises subprocess HTTP oracle and controlled mutants without pretending Git provenance."""
    from experiments import decisive_obligation_transfer as m
    import shutil
    fixture=tmp_path/'fixture';(fixture/'app').mkdir(parents=True)
    (fixture/'reports').mkdir()
    (fixture/'app/__init__.py').write_text('')
    (fixture/'reports/sample_prediction_request.json').write_text('{"value": 1}')
    (fixture/'app/schemas.py').write_text('''from pydantic import BaseModel
class PredictionRequest(BaseModel):
    value:int
''')
    (fixture/'app/inference.py').write_text('''class ModelNotLoadedError(RuntimeError):
    error_code = "model_not_loaded"
    status_code = 503
    public_message = "not loaded"
class ModelService:
    def is_loaded(self):return False
    def health(self):
        return {
            "status": "ok" if self.is_loaded() else "degraded",
            "model_loaded":False
        }
    def load(self):return None
    def predict(self, payload):raise ModelNotLoadedError()
''')
    (fixture/'app/monitoring.py').write_text('''def monitoring_dashboard_response(model_health):
    html = "<title>Netshield Monitoring</title>"
    return html
''')
    (fixture/'app/main.py').write_text('''from fastapi import FastAPI
from starlette.responses import JSONResponse
from app.inference import ModelService,ModelNotLoadedError
from app.schemas import PredictionRequest
from pydantic import BaseModel
from contextlib import asynccontextmanager
class ErrorResponse(BaseModel):
    error:str
    status_code:int

def error_response(exc):
    payload=ErrorResponse(error=exc.error_code,status_code=exc.status_code)
    return JSONResponse(status_code=exc.status_code, content=payload.model_dump())

@asynccontextmanager
async def lifespan(app):
    yield
app=FastAPI(lifespan=lifespan)
service=ModelService()
@app.get('/health')
def health():return service.health()
@app.post('/predict')
def predict(payload:PredictionRequest):
    try: return service.predict(payload)
    except ModelNotLoadedError as exc:return error_response(exc)
''')
    old=tmp_path/'old';shutil.copytree(fixture,old)
    (old/'app/main.py').write_text('''from fastapi import FastAPI
from contextlib import asynccontextmanager
@asynccontextmanager
async def lifespan(app):
    raise FileNotFoundError('Model file missing')
    yield
app=FastAPI(lifespan=lifespan)
''')
    def fake_extract(commit,cache,dest):
        src=old if commit==m.BEFORE else fixture
        shutil.copytree(src,dest,dirs_exist_ok=True)
        return {'commit':commit,'source_sha256':{}}
    monkeypatch.setattr(m,'extract_verified',fake_extract)
    monkeypatch.setattr(m,'verified_snapshot',lambda commit,cache,offline: {})
    summary=m.audit(tmp_path/'cache',tmp_path/'output')
    assert summary['baseline_claim_approval']['approved']
    assert summary['scenarios']==6
    assert summary['conditional_scoped_reuses']==8
    assert summary['controlled_regressions_detected']==3
    assert summary['unsafe_reuses_under_independent_observation']==0
    assert summary['historical_old_release_contract_failures']==1
