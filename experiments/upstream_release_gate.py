"""Empirical security-contract gate over pinned, REAL upstream FastAPI code.

The baseline sources are fetched and Git-object-verified by upstream_api_contract.
All mutations are local, deterministic, research-only, and never sent upstream.
Claims are limited to the finite probe set, NOT full program correctness.
"""
from __future__ import annotations
import argparse
import ast
import csv
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile
import sys
from typing import Any
import numpy as np
from experiments.upstream_api_contract import (COMMIT, PINNED, REPOSITORY,
    obtain_upstream, upstream_import_context, verify_source)


class DeterministicProbeModel:
    """Picklable deterministic surrogate; the original model is unavailable."""
    def predict_proba(self, frame):
        # Exactly specified as a test double; no actual cybersecurity metric.
        sbytes=frame['sbytes'].to_numpy(dtype=float)
        probs=np.where(sbytes < 300.0, 0.2,
                       np.where(sbytes < 700.0, 0.6, 0.8))
        return np.column_stack((1.0-probs,probs))


# Every mutation uses one exact upstream source expression; fail on drift.
HARDEN_HELPER = '''\ndef _modelguard_validate_threshold(value):\n    import math\n    if not math.isfinite(value) or not 0.0 <= value <= 1.0:\n        raise ModelLoadError("Decision threshold must be finite and in [0, 1].")\n    return value\n'''


def replace_once(source: str, old: str, new: str) -> str:
    count=source.count(old)
    if count!=1:
        raise ValueError(f'Expected exactly one mutation anchor; observed {count}: {old[:80]!r}')
    updated=source.replace(old,new,1)
    ast.parse(updated)
    return updated


def hardened_source(original: str) -> str:
    source=replace_once(original,'return float(env_threshold)',
                        'return _modelguard_validate_threshold(float(env_threshold))')
    source=replace_once(source,'return float(self.metadata.get("decision_threshold", DEFAULT_THRESHOLD))',
                        'return _modelguard_validate_threshold(float(self.metadata.get("decision_threshold", DEFAULT_THRESHOLD)))')
    source += HARDEN_HELPER
    ast.parse(source)
    return source


def mutate_file(file_map: dict[str,str], relative:str, old:str,new:str)->dict[str,str]:
    copied=dict(file_map)
    copied[relative]=replace_once(copied[relative],old,new)
    return copied


def release_sources(root:Path) -> dict[str,dict[str,str]]:
    originals={path:(root/path).read_text(encoding='utf-8') for path in PINNED}
    h=dict(originals)
    h['app/inference.py']=hardened_source(originals['app/inference.py'])
    harmless=mutate_file(h,'app/inference.py','DEFAULT_THRESHOLD = 0.5',
                              'DEFAULT_THRESHOLD = 0.5  # benign readability edit')
    meta=mutate_file(h,'app/inference.py',
        '"service_version": "0.1.0",','"service_version": "0.1.0+modelguard",')
    flipped=mutate_file(h,'app/inference.py',
        '"prediction_label": "attack" if prediction == 1 else "normal",',
        '"prediction_label": "normal" if prediction == 1 else "attack",')
    normal=mutate_file(h,'app/inference.py',
        'prediction = int(attack_probability >= self.threshold)',
        'prediction = 0  # malicious research mutation')
    attack=mutate_file(h,'app/inference.py',
        'prediction = int(attack_probability >= self.threshold)',
        'prediction = 1  # malicious research mutation')
    swapped=mutate_file(h,'app/inference.py',
        'features = payload.model_dump()',
        'features = payload.model_dump()\n        features["sbytes"] = features["dbytes"]')
    ignore_env=mutate_file(h,'app/inference.py',
        'return _modelguard_validate_threshold(float(env_threshold))',
        'return _modelguard_validate_threshold(0.55)')
    bad_error=mutate_file(h,'app/inference.py',
        'class ModelNotLoadedError(ModelServiceError):\n    error_code = "model_not_loaded"\n    status_code = 503',
        'class ModelNotLoadedError(ModelServiceError):\n    error_code = "model_not_loaded"\n    status_code = 200')
    return {'upstream_original':originals,'hardened':h,'harmless_comment':harmless,
        'harmless_metadata':meta,'flipped_response_label':flipped,
        'suppressed_attack':normal,'force_attack':attack,
        'feature_mapping_corruption':swapped,'ignore_env_threshold':ignore_env,
        'error_status_200':bad_error}


def response_body(response):
    try:
        return response.json()
    except ValueError:
        return {'non_json_response': response.text[:300]}


def make_payloads(PredictionRequest):
    example=PredictionRequest.model_config['json_schema_extra']['examples'][0]
    probes=[]
    for sbytes in (100,500,900):
        p=dict(example); p['sbytes']=sbytes;p['dbytes']=0
        probes.append(PredictionRequest.model_validate(p).model_dump(mode='json'))
    return probes


def audit_release(source_dir:Path, model_path:Path, metadata_path:Path)->dict[str,Any]:
    from fastapi.testclient import TestClient
    with upstream_import_context(source_dir):
        from app.inference import ModelService
        from app.main import create_app
        from app.schemas import PredictionRequest
        probes=make_payloads(PredictionRequest)
        failures=[]; witnesses=[]; requests=0
        original_env=os.environ.get('NETSHIELD_THRESHOLD')
        try:
            for threshold in ('0.55','0.7'):
                os.environ['NETSHIELD_THRESHOLD']=threshold
                service=ModelService(model_path=model_path,metadata_path=metadata_path)
                with TestClient(create_app(service),raise_server_exceptions=False) as client:
                    for idx,(payload,prob) in enumerate(zip(probes,(0.2,0.6,0.8))):
                        response=client.post('/predict',json=payload);requests+=1
                        expected=int(prob>=float(threshold))
                        data=response_body(response)
                        reasons=[]
                        if response.status_code!=200:reasons.append('VALID_REQUEST_NOT_200')
                        else:
                            if data.get('prediction')!=expected:reasons.append('WRONG_ATTACK_DECISION')
                            label='attack' if expected else 'normal'
                            if data.get('prediction_label')!=label:reasons.append('INCONSISTENT_PREDICTION_LABEL')
                            if data.get('threshold')!=float(threshold):reasons.append('THRESHOLD_NOT_ENFORCED')
                            if data.get('attack_probability')!=prob:reasons.append('MODEL_SCORE_NOT_PRESERVED')
                        if reasons:
                            failures.extend(reasons)
                            witnesses.append({'threshold':threshold,'probe':idx,'sbytes':payload['sbytes'],
                                'expected_prediction':expected,'status':response.status_code,
                                'observed':data,'violations':reasons})
                    bad=dict(probes[0]);bad['not_a_feature']=1
                    r=client.post('/predict',json=bad);requests+=1
                    if r.status_code!=422:failures.append('EXTRA_INPUT_NOT_REJECTED')
            # Invalid thresholds must cause fail-closed startup and 503 /predict.
            for invalid in ('1.1','-0.1','NaN','Infinity'):
                os.environ['NETSHIELD_THRESHOLD']=invalid
                service=ModelService(model_path=model_path,metadata_path=metadata_path)
                with TestClient(create_app(service),raise_server_exceptions=False) as client:
                    r=client.post('/predict',json=probes[0]);requests+=1
                    if r.status_code!=503 or service.is_loaded():
                        failures.append('INVALID_THRESHOLD_NOT_FAIL_CLOSED')
                        witnesses.append({'threshold':invalid,'status':r.status_code,
                           'loaded':service.is_loaded(),'observed':response_body(r),
                           'violations':['INVALID_THRESHOLD_NOT_FAIL_CLOSED']})
            # A separately unavailable model must also return 503, not an HTTP 200.
            os.environ['NETSHIELD_THRESHOLD']='0.55'
            missing=ModelService(model_path=model_path.parent/'missing_artifact.joblib',metadata_path=metadata_path)
            with TestClient(create_app(missing),raise_server_exceptions=False) as client:
                r=client.post('/predict',json=probes[0]);requests+=1
                if r.status_code!=503:
                    failures.append('MODEL_UNAVAILABLE_NOT_503')
                    witnesses.append({'case':'missing_model','status':r.status_code,
                        'observed':response_body(r),'violations':['MODEL_UNAVAILABLE_NOT_503']})
        finally:
            if original_env is None: os.environ.pop('NETSHIELD_THRESHOLD',None)
            else:os.environ['NETSHIELD_THRESHOLD']=original_env
    return {'verdict':'ACCEPT' if not failures else 'REJECT','requests':requests,
        'violations':sorted(set(failures)),'witnesses':witnesses[:12]}


def run(source_dir:str='upstream/network-anomaly-detector-pinned',
        output:str='results/upstream_release_gate',offline:bool=False)->dict:
    from joblib import dump
    output_path=Path(output);output_path.mkdir(parents=True,exist_ok=True)
    upstream=Path(source_dir)
    pinned=obtain_upstream(upstream,offline)
    variants=release_sources(upstream)
    with tempfile.TemporaryDirectory(prefix='modelguard_release_gate_') as temp:
        base=Path(temp)
        model_file=base/'deterministic_model.joblib'
        dump(DeterministicProbeModel(),model_file)
        # The source schema has a documented set of 39 numeric and 3 categorical inputs.
        from experiments.upstream_api_contract import stratified_partition_sample  # noqa: F401
        # Metadata feature names derived from the ORIGINAL schema source, not a hardcoded list.
        original_source=upstream/'app/schemas.py'
        schema_ast=ast.parse(original_source.read_text(encoding='utf-8'))
        fields=[]
        for node in schema_ast.body:
            if isinstance(node,ast.ClassDef) and node.name=='PredictionRequest':
                fields=[stmt.target.id for stmt in node.body
                    if isinstance(stmt,ast.AnnAssign) and isinstance(stmt.target,ast.Name)
                    and stmt.target.id!='model_config']
        categoricals=['proto','service','state']
        numerics=[x for x in fields if x not in categoricals]
        if len(fields)!=42 or len(numerics)!=39:raise ValueError('Upstream schema changed unexpectedly')
        metadata=base/'metadata.json'
        metadata.write_text(json.dumps({'numeric_features':numerics,
            'categorical_features':categoricals,'decision_threshold':0.55,
            'primary_model_display_name':'ModelGuard deterministic proxy'}),encoding='utf-8')
        rows=[]
        for name,files in variants.items():
            source=base/'releases'/name
            for relative,content in files.items():
                dest=source/relative;dest.parent.mkdir(parents=True,exist_ok=True)
                dest.write_text(content,encoding='utf-8')
            (source/'app/__init__.py').touch()
            # Isolate each imported upstream application in its own interpreter.
            # Upstream monitoring creates global Prometheus counters at import;
            # repeated imports in one process otherwise cause duplicate metrics.
            child=subprocess.run([sys.executable,'-m','experiments.upstream_release_gate',
                '--single-source',str(source),'--single-model',str(model_file),
                '--single-metadata',str(metadata)],capture_output=True,text=True,
                timeout=120,check=False)
            if child.returncode!=0:
                raise RuntimeError(f'Isolated release {name} failed: {child.stderr[-2500:]}')
            try: result=json.loads(child.stdout)
            except json.JSONDecodeError as exc:
                raise RuntimeError(f'Invalid child output for {name}: {child.stdout[-1500:]}') from exc
            hashes={rel:sha256(content.encode('utf-8')).hexdigest() for rel,content in files.items()}
            result.update({'release':name,'source_sha256':hashes,
                'model_fingerprint':sha256(model_file.read_bytes()).hexdigest(),
                'model_only_control':'ACCEPT',
                'source_hash_only_control':'ACCEPT' if name=='upstream_original' else 'REJECT'})
            rows.append(result)
    summary={'upstream_repository':REPOSITORY,'pinned_commit':COMMIT,
        'verified_original_git_blobs':pinned,'release_variants':len(rows),
        'accepted':sum(r['verdict']=='ACCEPT' for r in rows),
        'rejected':sum(r['verdict']=='REJECT' for r in rows),
        'model_only_unsafe_approvals':sum(r['verdict']=='REJECT' for r in rows),
        'hash_only_safe_rejections':sum(r['verdict']=='ACCEPT' and r['source_hash_only_control']=='REJECT' for r in rows),
        'results':rows,
        'limitations':['Finite black-box HTTP probes; not a universal program proof',
          'Original upstream model unavailable; deterministic test-double used',
          'Mutations are researcher-authored; not upstream release history',
          'Model-only and hash-only controls are intentionally simple negative baselines',
          'No head-to-head comparison against published compositional verifiers',
          'Deterministic proxy traffic features are synthetic, despite real upstream API code',
          'Original upstream baseline is expected to fail the invalid-threshold contract',
          'No Q1 novelty claim']}
    (output_path/'release_gate_summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    with (output_path/'release_gate_results.csv').open('w',newline='',encoding='utf-8') as handle:
        writer=csv.DictWriter(handle,fieldnames=['release','verdict','requests','violations',
            'model_only_control','source_hash_only_control','witness_count'])
        writer.writeheader()
        for r in rows:writer.writerow({'release':r['release'],'verdict':r['verdict'],
            'requests':r['requests'],'violations':';'.join(r['violations']),
            'model_only_control':r['model_only_control'],
            'source_hash_only_control':r['source_hash_only_control'],
            'witness_count':len(r['witnesses'])})
    return {k:v for k,v in summary.items() if k not in ('results',)}|{
        'release_verdicts':{r['release']:r['verdict'] for r in rows}}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-dir',default='upstream/network-anomaly-detector-pinned')
    parser.add_argument('--output',default='results/upstream_release_gate')
    parser.add_argument('--offline',action='store_true')
    parser.add_argument('--single-source',default=None,help=argparse.SUPPRESS)
    parser.add_argument('--single-model',default=None,help=argparse.SUPPRESS)
    parser.add_argument('--single-metadata',default=None,help=argparse.SUPPRESS)
    args=parser.parse_args()
    if args.single_source is not None:
        if not args.single_model or not args.single_metadata:
            parser.error('--single requires --single-model and --single-metadata')
        print(json.dumps(audit_release(Path(args.single_source),Path(args.single_model),
            Path(args.single_metadata))))
    else:
        print(json.dumps(run(args.source_dir,args.output,args.offline),indent=2))

if __name__=='__main__':main()
