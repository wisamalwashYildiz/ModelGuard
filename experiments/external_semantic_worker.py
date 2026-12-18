"""Independent finite-probe oracle; no candidate decision inputs."""
import json
from pathlib import Path
import sys
import threading
import os


def main():
    name, root, model, baseline, dest = sys.argv[1:]
    root, model, dest = Path(root).resolve(), Path(model).resolve(), Path(dest)
    reference=json.loads(Path(baseline).read_text(encoding='utf-8-sig'))
    sys.path.insert(0,str(root/'src'))
    sys.path.insert(0,str(root))
    # Profile only Python calls within the checked-out application. The cumulative
    # prefix retains initialization and earlier stateful requests.
    executed=set(); prefixes_by_request=[]; opened=set()
    def profile(frame,event,arg):
        if event != 'call': return
        filename=frame.f_code.co_filename
        if not filename.startswith(str(root)): return
        try: rel=Path(filename).resolve().relative_to(root).as_posix()
        except (ValueError,OSError): return
        executed.add(rel)
    tracing=os.environ.get('MG_REFERENCE_TRACE')=='1'
    def audit(event,args):
        if event!='open' or not args or not isinstance(args[0],(str,bytes)): return
        filename=os.fsdecode(args[0])
        if not filename.startswith(str(root)): return
        try: opened.add(Path(filename).resolve().relative_to(root).as_posix())
        except (ValueError,OSError): pass
    if tracing:
        sys.addaudithook(audit)
        sys.setprofile(profile); threading.setprofile(profile)
    def capture(r):
        if tracing: prefixes_by_request.append(sorted(executed))
        try: body=r.json() if name=='MLflow' else r.get_json()
        except ValueError: body=r.text
        return {'status':r.status_code,'body':body}
    if name=='PhishGuard':
        from app import create_app, routes
        from app.config import TestingConfig
        class ProbeConfig(TestingConfig):
            MODEL_PATH=model
        app=create_app(ProbeConfig)
        app.config["PROPAGATE_EXCEPTIONS"]=False
        client=app.test_client()
        routes._model=None
        url='https://example.com'
        available=capture(client.get('/api/health'))
        pred=capture(client.post('/api/predict',json={'url':url}))
        invalid=capture(client.post('/api/predict',json={'url':''}))
        batch=capture(client.post('/api/batch',json={'urls':[url]*51}))
        routes._model=None
        missing=model.parent/'intentionally_missing.joblib'
        if missing.exists(): raise ValueError('Missing-model fixture exists')
        app.config['MODEL_PATH']=missing
        health=capture(client.get('/api/health'))
        rejection=capture(client.post('/api/predict',json={'url':url}))
        checks={'PG-O1':health['status']==200,
                'PG-O2':isinstance(health['body'],dict) and health['body'].get('status')=='degraded' and health['body'].get('model_loaded') is False,
                'PG-O3':rejection['status']==503,
                'PG-O4':invalid['status']==400,
                'PG-O5':pred['status']==200 and isinstance(pred['body'],dict) and pred['body'].get('label')==reference['direct_label'],
                'PG-O6':batch['status']==400}
        results={'available_health':available,'prediction':pred,'invalid_url':invalid,'oversized_batch':batch,'missing_health':health,'missing_prediction':rejection}
        prefixes=('app','phishguard')
    else:
        import mlflow.pyfunc
        from mlflow.pyfunc.scoring_server import init
        from fastapi.testclient import TestClient
        loaded=mlflow.pyfunc.load_model(str(model))
        client=TestClient(init(loaded),raise_server_exceptions=False)
        ping=capture(client.get('/ping')); health=capture(client.get('/health'))
        payload={'dataframe_split':{'columns':['feature_a','feature_b'],'data':[[0.,1.],[.2,.8],[.4,.6],[.6,.4],[.8,.2],[1.,0.]]}}
        pred=capture(client.post('/invocations',json=payload))
        invalid=capture(client.post('/invocations',content='{invalid-json',headers={'Content-Type':'application/json'}))
        schema=capture(client.post('/invocations',json={'dataframe_split':{'columns':['unexpected_feature'],'data':[[1.]]}}))
        unsupported=capture(client.post('/invocations',content='invalid',headers={'Content-Type':'text/plain'}))
        checks={'ML-O1':ping['status']==200,'ML-O2':health['status']==200,
                'ML-O3':pred['status']==200 and isinstance(pred['body'],dict) and pred['body'].get('predictions')==reference['direct_predictions'],
                'ML-O4':400<=invalid['status']<500,'ML-O5':400<=schema['status']<500,'ML-O6':400<=unsupported['status']<500}
        results={'ping':ping,'health':health,'prediction':pred,'invalid_json':invalid,'invalid_schema':schema,'unsupported_content_type':unsupported}
        prefixes=('mlflow',)
    # Detect an editable-install fallback to the original source tree.
    imported={}
    for key, mod in list(sys.modules.items()):
        if not any(key==p or key.startswith(p+'.') for p in prefixes): continue
        file=getattr(mod,'__file__',None)
        if file:
            path=Path(file).resolve()
            if not path.is_relative_to(root): raise ValueError(f'Unexpected import origin: {key}: {path}')
            imported[key]=path.relative_to(root).as_posix()
    if tracing:
        sys.setprofile(None); threading.setprofile(None)
        indices=({'PG-O1':4,'PG-O2':4,'PG-O3':5,'PG-O4':2,'PG-O5':1,'PG-O6':3}
                 if name=='PhishGuard' else
                 {'ML-O1':0,'ML-O2':1,'ML-O3':2,'ML-O4':3,'ML-O5':4,'ML-O6':5})
        results['opened_repository_paths']=sorted(opened)
        results['trace_prefixes']={k:prefixes_by_request[i] for k,i in indices.items()}
    results['checks']=checks; results['import_origins']=imported
    dest.write_text(json.dumps(results,indent=2,sort_keys=True),encoding='utf-8')

if __name__=='__main__': main()
