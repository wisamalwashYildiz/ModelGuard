"""Frozen ModelGuard v1.5: measured obligation transfer across real upstream releases.

Scope: only three ABSENT-MODEL HTTP observations on a pinned FastAPI service,
not general IDS security, formal verification of arbitrary Python, or model quality.
Reference evidence is generated from actual isolated HTTP requests, never fixtures.
"""
from __future__ import annotations
import argparse
import ast
import copy
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from experiments.independent_history_audit import verified_snapshot, relevant
from experiments.real_hardening_differential import extract_verified, observe_worker, BEFORE, AFTER

PACKAGED = '668ae8a83a3c674e0b0019ae48e676951557b4ee'
CLAIMS = ('health_http_200','health_reports_degraded','predict_refuses_missing_model_503','predict_error_identifies_missing_model')
SOURCE = ('app/inference.py','app/main.py','app/schemas.py','app/monitoring.py')
# Runtime input constraints: no model files, no NETSHIELD_THRESHOLD, pinned Python environment.


def observed_claims(ob: dict) -> dict[str,bool]:
    return {
        'health_http_200': ob.get('startup') == 'STARTED' and ob.get('health_status') == 200,
        'health_reports_degraded': ob.get('health_model_loaded') is False and ob.get('health_state') == 'degraded',
        'predict_refuses_missing_model_503': ob.get('predict_status') == 503,
        'predict_error_identifies_missing_model': ob.get('predict_error') == 'model_not_loaded',
    }


def approval_from_measurement(ob:dict)->dict:
    values=observed_claims(ob)
    return {'values':values,'approved':all(values.values()),
            'basis':'DIRECT_LOCAL_HTTP_OBSERVATIONS_ONLY',
            'attested_by_third_party':False,'universal_behavior_proof':False}


def _normalized_ast(source:bytes, omit_function:str|None=None)->str:
    tree=ast.parse(source.decode('utf-8'))
    if omit_function:
        funcs=[x for x in tree.body if isinstance(x,(ast.FunctionDef,ast.AsyncFunctionDef)) and x.name==omit_function]
        if len(funcs)!=1:raise ValueError('Expected one audited monitoring function')
        # Preserve signature, defaults, annotations, and decorators; erase body only.
        funcs[0].body=[ast.Pass()]
    return ast.dump(tree,include_attributes=False)


def monitor_only_safe_rewrite(before:Path, candidate:Path)->bool:
    """Proof for a very narrow change: only body of unused dashboard function changed.

    Assumes no monkeypatching/reflection, normal module loading, no callback invoking
    dashboard function on /health or /predict, and unmodified import/module top level.
    Neither file path nor function name is accepted as a user-selected parameter.
    """
    a=(before/'app/monitoring.py').read_bytes()
    b=(candidate/'app/monitoring.py').read_bytes()
    if a==b:return True
    try:
        return _normalized_ast(a,'monitoring_dashboard_response') == _normalized_ast(b,'monitoring_dashboard_response')
    except (SyntaxError,UnicodeDecodeError,ValueError):return False


def transfer_decision(reference:Path,candidate:Path,approved:dict[str,bool],
                      reference_provenance:bool=True, candidate_provenance:bool=True)->dict:
    """Fail closed: no approval, missing source, or changed imports/semantics -> recheck.

    This is a conservative scoped dependency proof, NOT a universal program proof.
    """
    if not reference_provenance or not candidate_provenance:
        return {'route':'REVALIDATE','reason':'UNVERIFIED_SOURCE_PROVENANCE','claims':{k:'NO_REUSE' for k in CLAIMS}}
    if set(approved)!=set(CLAIMS) or not all(approved.values()):
        return {'route':'REVALIDATE','reason':'BASELINE_NOT_APPROVED','claims':{k:'NO_REUSE' for k in CLAIMS}}
    if any(not (reference/p).is_file() or not (candidate/p).is_file() for p in SOURCE):
        return {'route':'REVALIDATE','reason':'MISSING_SOURCE_DEPENDENCY','claims':{k:'NO_REUSE' for k in CLAIMS}}
    if any((reference/p).read_bytes() != (candidate/p).read_bytes() for p in SOURCE[:3]):
        return {'route':'REVALIDATE','reason':'INFERENCE_ROUTE_OR_SCHEMA_CHANGED','claims':{k:'NO_REUSE' for k in CLAIMS}}
    if (reference/SOURCE[3]).read_bytes() == (candidate/SOURCE[3]).read_bytes():
        reason='PINNED_CORE_BYTES_UNCHANGED'
    elif monitor_only_safe_rewrite(reference,candidate):
        reason='UNUSED_MONITORING_DASHBOARD_BODY_ONLY'
    else:
        return {'route':'REVALIDATE','reason':'MONITORING_IMPORT_OR_OTHER_CODE_CHANGED','claims':{k:'NO_REUSE' for k in CLAIMS}}
    return {'route':'REUSE_CONDITIONAL','reason':reason,'claims':{k:'REUSED_SCOPED' for k in CLAIMS}}


def _worker(snapshot:Path)->dict:
    return observe_worker(snapshot)


def _observe_in_subprocess(snapshot:Path)->tuple[dict,float]:
    env=os.environ.copy();env.pop('NETSHIELD_THRESHOLD',None)
    t0=time.perf_counter()
    result=subprocess.run([sys.executable,'-m','experiments.decisive_obligation_transfer','--worker',str(snapshot)],
                          capture_output=True,text=True,env=env,timeout=90)
    elapsed=(time.perf_counter()-t0)*1000
    if result.returncode:raise RuntimeError('Worker failed: '+result.stderr[-1300:])
    return json.loads(result.stdout.strip()),elapsed


def _replace_exact(path:Path,old:str,new:str)->None:
    s=path.read_text(encoding='utf-8')
    count=s.count(old)
    if count!=1:raise RuntimeError(f'Expected unique mutation anchor in {path}, observed {count}: {old!r}')
    path.write_text(s.replace(old,new),encoding='utf-8')


def _mutate(kind:str, dest:Path)->None:
    if kind=='dashboard_body_rewrite':
        _replace_exact(dest/'app/monitoring.py','<title>Netshield Monitoring</title>',
                       '<title>Netshield Monitoring — Dashboard Revision</title>')
    elif kind=='wrong_http_status':
        _replace_exact(dest/'app/main.py','return JSONResponse(status_code=exc.status_code, content=payload.model_dump())',
                       'return JSONResponse(status_code=200, content=payload.model_dump())')
    elif kind=='false_health_state':
        _replace_exact(dest/'app/inference.py','"status": "ok" if self.is_loaded() else "degraded",',
                       '"status": "ok" if self.is_loaded() else "ok",')
    elif kind=='hide_missing_model_error':
        _replace_exact(dest/'app/inference.py','error_code = "model_not_loaded"',
                       'error_code = "request_failed"')
    elif kind=='unchanged':pass
    else:raise ValueError('Unknown controlled mutation '+kind)


def audit(cache:Path,output:Path)->dict:
    output.mkdir(parents=True,exist_ok=True)
    real_refs={sha:verified_snapshot(sha,cache,offline=True) for sha in (BEFORE,AFTER,PACKAGED)}
    a,b=real_refs[AFTER],real_refs[PACKAGED]
    package_dep_changes=sorted(k for k in set(a)|set(b) if relevant(k) and a.get(k)!=b.get(k))
    if package_dep_changes:
        raise RuntimeError('Genuine successor changed unverified dependency files: '+str(package_dep_changes))
    reports=[]
    with tempfile.TemporaryDirectory(prefix='mg_obligation_transfer_') as tmp:
        root=Path(tmp)
        before=root/'before';after=root/'after';packaged=root/'packaged'
        for sha,dest in ((BEFORE,before),(AFTER,after),(PACKAGED,packaged)):
            dest.mkdir();extract_verified(sha,cache,dest)
        old_obs,old_ms=_observe_in_subprocess(before)
        baseline,base_ms=_observe_in_subprocess(after)
        approval=approval_from_measurement(baseline)
        if not approval['approved']:
            raise RuntimeError('Reference security obligation NOT verified: '+str(baseline))
        scenarios=[
           ('real_hardening_from_old','REAL_UPSTREAM',before,True),
           ('real_packaging_successor','REAL_UPSTREAM',packaged,True),
           ('controlled_dashboard_change','RESEARCH_CONTROLLED',packaged,True),
           ('controlled_http_status_bug','RESEARCH_CONTROLLED',packaged,True),
           ('controlled_health_state_bug','RESEARCH_CONTROLLED',packaged,True),
           ('controlled_error_code_bug','RESEARCH_CONTROLLED',packaged,True),
        ]
        for name,origin,src,source_provenance in scenarios:
            dest=root/name
            dest.mkdir();extract_verified(BEFORE if name=='real_hardening_from_old' else PACKAGED,cache,dest)
            kind={'controlled_dashboard_change':'dashboard_body_rewrite',
                  'controlled_http_status_bug':'wrong_http_status',
                  'controlled_health_state_bug':'false_health_state',
                  'controlled_error_code_bug':'hide_missing_model_error'}.get(name,'unchanged')
            _mutate(kind,dest)
            candidate_provenance=source_provenance  # Verified upstream bytes or authenticated local test mutation.
            # Controlled transformations are authenticated to locally generated test
            # source ONLY, never mistaken for upstream authorship.
            decision=transfer_decision(after,dest,approval['values'],True,candidate_provenance)
            candidate_obs,check_ms=_observe_in_subprocess(dest)
            actual=observed_claims(candidate_obs)
            # Independent execution oracle checks every proposed claim, including
            # those the incremental path would normally skip.
            false_reuses=[k for k,v in decision['claims'].items()
                          if v=='REUSED_SCOPED' and not actual[k]]
            if false_reuses:raise RuntimeError('UNSOUND REUSE DETECTED: '+str(false_reuses))
            if name=='real_packaging_successor' and decision['route']!='REUSE_CONDITIONAL':
                raise RuntimeError('Genuine packaging change unexpectedly lost scoped reuse')
            if name=='controlled_dashboard_change' and decision['route']!='REUSE_CONDITIONAL':
                raise RuntimeError('Function-body isolation did not recognize supported case')
            if name.endswith('_bug') and all(actual.values()):
                raise RuntimeError('Controlled regression was not detected by independent observation: '+name)
            rows={k:{'baseline_approved':approval['values'][k],
                     'transfer':decision['claims'][k],
                     'independent_observed_pass':actual[k],
                     'oracle_agrees':decision['claims'][k]!='REUSED_SCOPED' or actual[k]} for k in CLAIMS}
            reports.append({'case':name,'origin':origin,
                            'source_changed':any((after/p).read_bytes()!=(dest/p).read_bytes() for p in SOURCE),
                            'decision':decision,'claims':rows,'observed':candidate_obs,
                            'independent_recheck_ms':round(check_ms,3),
                            'source_sha256':{p:hashlib.sha256((dest/p).read_bytes()).hexdigest() for p in SOURCE}})
        reused=sum(1 for r in reports for x in r['claims'].values() if x['transfer']=='REUSED_SCOPED')
        regressions=sum(1 for r in reports if not all(x['independent_observed_pass'] for x in r['claims'].values()))
        actual_false_reuse=sum(1 for r in reports for x in r['claims'].values() if x['transfer']=='REUSED_SCOPED' and not x['independent_observed_pass'])
        summary={'project':'ModelGuard v1.5 frozen research baseline','baseline_upstream_commit':AFTER,
          'baseline_source_verified':True,'baseline_local_observations':baseline,
          'baseline_claim_approval':approval,'baseline_probe_ms':round(base_ms,3),
          'old_real_upstream_observations':old_obs,'old_probe_ms':round(old_ms,3),
          'real_successor_commit':PACKAGED, 'genuine_successor_relevant_dependency_changes':package_dep_changes,
          'scenarios':len(reports),
          'claims_per_scenario':len(CLAIMS),'total_claim_decisions':len(CLAIMS)*len(reports),
          'conditional_scoped_reuses':reused,'controlled_regressions_detected':regressions-1 if not all(observed_claims(old_obs).values()) else regressions,
          'historical_old_release_contract_failures':int(not all(observed_claims(old_obs).values())),
          'unsafe_reuses_under_independent_observation':actual_false_reuse,
          'frozen_baseline_comparison':{
             'whole_repository_hash_reused_claims':0,
             'four_file_exact_identity_reused_claims':sum(len(CLAIMS) for r in reports if not r['source_changed']),
             'restricted_obligation_slice_reused_claims':reused,
             'full_reverification_probe_claims':len(CLAIMS)*len(reports),
             'incremental_probe_claims_required_for_decisions':len(CLAIMS)*len(reports)-reused,
             'note':'All independent full probes are still run as oracle; avoided probes are counterfactual, not measured runtime savings'},
          'records':reports,'scope':'FOUR LOCAL ABSENT-MODEL HTTP OBSERVATIONS ONLY',
          'limitations':[
            'Baseline approved by local HTTP measurements, not an independent external authority',
            'Real repository successor changes only packaging and non-core files; this is not a behavior-changing source commit',
            'The source-changing dashboard case and violations are deliberately researcher-authored controls',
            'Conditional reuse relies on pinned runtime, no monkeypatching/reflection, and audited call-graph assumption',
            'No signed build/deployment attestation; Git tree bytes alone do not verify runtime image',
            'An independent execution oracle validates these selected concrete tests, not all possible inputs',
            'No proof of false-positive-rate or attack-detection contract, and no general formal verification',
            'The test suite is small and cannot establish statistically significant speedups or broad Q1 novelty',
            'No new academic literature; prior comparison set frozen']}
        (output/'decisive_obligation_transfer_summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
        with (output/'decisive_obligation_transfer_claims.csv').open('w',newline='',encoding='utf-8') as f:
            w=csv.writer(f);w.writerow(('case','origin','claim','method_reuse','observed_pass','reused_correct'))
            for r in reports:
                for k,x in r['claims'].items():
                    w.writerow((r['case'],r['origin'],k,x['transfer'],x['independent_observed_pass'],x['oracle_agrees']))
        return summary


def main()->None:
    p=argparse.ArgumentParser()
    p.add_argument('--cache',default='results/upstream_commit_cache')
    p.add_argument('--output',default='results/decisive_obligation_transfer')
    p.add_argument('--worker')
    a=p.parse_args()
    if a.worker:print(json.dumps(_worker(Path(a.worker))))
    else:
        result=audit(Path(a.cache),Path(a.output))
        print(json.dumps({k:v for k,v in result.items() if k!='records'},indent=2))

if __name__=='__main__':main()
