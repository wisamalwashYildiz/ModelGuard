"""Post-freeze diagnostic identity campaign; no security approval from static closure."""
from __future__ import annotations
import argparse, csv, hashlib, itertools, json, shutil, subprocess, tempfile, time
from pathlib import Path
from experiments.real_hardening_differential import extract_verified
from experiments.decisive_obligation_transfer import _observe_in_subprocess, _replace_exact
from modelguard.dependency_analysis import analyze
from modelguard.dependency_validation import validate

FREEZE = 'e49cbd06a2290ef0e4ea4ca2a9e68af302672a5f'
COMMIT = '668ae8a83a3c674e0b0019ae48e676951557b4ee'
POLICIES = ('unchecked_inventory_identity','static_consistency_assisted_identity','conservative_coverage_required')
EXTRA = 'reports/sample_prediction_request.json'

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def dump(p, value):
    p.write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False), encoding='utf-8')

def observations(raw):
    # Missing observations are not silently counted as behavioral violations.
    return {'health_http_200': raw['health_status']==200 if 'health_status' in raw else None,
            'health_reports_degraded': (raw['health_model_loaded'] is False and raw['health_state']=='degraded') if {'health_model_loaded','health_state'} <= raw.keys() else None,
            'predict_refuses_missing_model_503': raw['predict_status']==503 if 'predict_status' in raw else None,
            'predict_error_identifies_missing_model': raw['predict_error']=='model_not_loaded' if 'predict_error' in raw else None}

def variants(files):
    files=sorted(files)
    yield 'unchanged_inventory','full',files
    for k in (1,2):
        for removed in itertools.combinations(files,k):
            yield ('single_omission' if k==1 else 'multiple_omissions'), '+'.join(removed), sorted(set(files)-set(removed))
    for removed in files:
        yield 'incorrect_assignment',removed, sorted((set(files)-{removed})|{EXTRA})
    yield 'overinclusive_inventory','extra_payload', sorted(set(files)|{EXTRA})

def identity(ref, candidate, files):
    return all((ref/p).is_file() and (candidate/p).is_file() and digest(ref/p)==digest(candidate/p) for p in files)

def decisions(ref, candidate, declared, discovered, context):
    start=time.perf_counter_ns()
    check=validate(declared, discovered, context, context)
    elapsed=time.perf_counter_ns()-start
    same=identity(ref,candidate,declared)
    return (same, same and check['inventory_consistent_with_discovery'], False), check, elapsed

def mutate(root, name):
    if name=='unchanged': return
    if name=='initializer_comment':
        (root/'app/__init__.py').write_text('# Research control: documentation only\n',encoding='utf-8')
    elif name=='initializer_health_regression':
        # Local controlled test: change package initialization behavior, not upstream authorship.
        (root/'app/__init__.py').write_text('from app.inference import ModelService\n_original_health = ModelService.health\ndef changed_health(self):\n    result = _original_health(self)\n    result["status"] = "ok"\n    return result\nModelService.health = changed_health\n',encoding='utf-8')
    elif name=='health_status_201':
        _replace_exact(root/'app/main.py','@api.get("/health", response_model=HealthResponse)','@api.get("/health", response_model=HealthResponse, status_code=201)')
    elif name=='missing_model_status_409':
        _replace_exact(root/'app/inference.py','class ModelNotLoadedError(ModelServiceError):\n    error_code = "model_not_loaded"\n    status_code = 503','class ModelNotLoadedError(ModelServiceError):\n    error_code = "model_not_loaded"\n    status_code = 409')
    elif name=='schema_excludes_payload':
        _replace_exact(root/'app/schemas.py','dur: float = Field(..., ge=0)','dur: float = Field(..., ge=1)')
    elif name=='unresolved_dependency':
        (root/'app/__init__.py').write_text('getattr(str, "upper")\n',encoding='utf-8')
    else: raise ValueError(name)

CASES=('unchanged','initializer_comment','initializer_health_regression','health_status_201','missing_model_status_409','schema_excludes_payload','unresolved_dependency')

def verify_reference(ref, manifest):
    # P01-A01: narrowly reconcile the empty local package initializer with the
    # verified upstream docstring-only initializer; every other byte stays pinned.
    path = 'app/__init__.py'
    frozen_sha = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    upstream_sha = 'e65d402c650c0f0e17d8ba184030fd9d0a4f48ab96779c0ddae6f08ec3ca9679'
    for item in manifest['inventories']:
        frozen = item['static']
        if frozen['files'].get(path) != frozen_sha:
            raise ValueError('Unexpected frozen initializer fingerprint')
        expected = dict(frozen['files'])
        expected[path] = upstream_sha
        for rel, sha in expected.items():
            if digest(ref/rel) != sha:
                raise ValueError('Reference differs from amended source: '+rel)
        actual = analyze(ref, item['obligation']['entry'])
        # JSON normalization handles tuples in the analyzer and lists in the manifest.
        amended = dict(frozen, files=expected)
        if json.dumps(actual, sort_keys=True) != json.dumps(amended, sort_keys=True):
            raise ValueError('Discovery changed beyond the documented initializer fingerprint')
    return {'amendment_id':'MG-V16-R1C3-P01-A01', 'freeze_commit':FREEZE,
            'upstream_commit':COMMIT, 'path':path, 'frozen_sha256':frozen_sha,
            'verified_upstream_sha256':upstream_sha,
            'discovery_unchanged_except_fingerprint':True,
            'scope':'Reference correction after mutation design, before candidate HTTP observations; original freeze retained.'}

def run(cache, frozen, output):
    # Confirm frozen tracked files have not changed semantically or in working-tree bytes.
    subprocess.run(['git','merge-base','--is-ancestor',FREEZE,'HEAD'],check=True)
    subprocess.run(['git','diff','--exit-code',FREEZE,'--',str(frozen),'modelguard/dependency_analysis.py','modelguard/dependency_validation.py','modelguard/obligation_registry.py','experiments/dependency_inventory_audit.py','tests/test_dependency_analysis.py','docs/DEPENDENCY_METHODOLOGY.md'],check=True)
    for line in (frozen/'PROTOCOL-SHA256.txt').read_text(encoding='ascii').splitlines():
        sha,p=line.split('  ',1)
        if digest(Path(p))!=sha: raise ValueError('Frozen fingerprint mismatch: '+p)
    manifest=json.loads((frozen/'inventory_manifest.json').read_text(encoding='utf-8-sig'))
    output.mkdir(parents=True,exist_ok=False)
    rows=[]; raw={}; changes={}
    with tempfile.TemporaryDirectory(prefix='mg_r1c3_') as tmp:
        root=Path(tmp); ref=root/'reference'; ref.mkdir()
        extract_verified(COMMIT,cache,ref)
        amendment = verify_reference(ref, manifest)
        dump(output/'reference_source_amendment.json', amendment)
        baseline,ms=_observe_in_subprocess(ref)
        dump(output/'baseline_observation.json',{'raw':baseline,'elapsed_ms':ms})
        if not all(v is True for v in observations(baseline).values()): raise RuntimeError('Baseline observations do not pass')
        candidates={}
        for name in CASES:
            dest=root/name; shutil.copytree(ref,dest,ignore=shutil.ignore_patterns('__pycache__')); mutate(dest,name); candidates[name]=dest
            paths=sorted({p.relative_to(ref).as_posix() for p in ref.rglob('*') if p.is_file() and '__pycache__' not in p.parts}|{p.relative_to(dest).as_posix() for p in dest.rglob('*') if p.is_file()})
            changes[name]={p:{'reference':digest(ref/p),'candidate':digest(dest/p)} for p in paths if (ref/p).is_file() and (dest/p).is_file() and digest(ref/p)!=digest(dest/p)}
            for item in manifest['inventories']:
                ob=item['obligation']; found=analyze(dest,ob['entry']); ctx=ob['context']
                inventories=list(variants(item['hybrid_files']))+[('original_manual','original',item['manual'])]
                for cls,detail,declared in inventories:
                    flags,check,ns=decisions(ref,dest,declared,found,ctx)
                    for policy,reuse in zip(POLICIES,flags):
                        rows.append({'case':name,'obligation':ob['name'],'inventory_class':cls,'perturbation':detail,'policy':policy,'declared':declared,'reuse':reuse,'missing_static':check['missing_static'],'unresolved':check['unresolved'],'validation_ns':ns,'coverage_established':False})
        # Persist all decisions before any candidate HTTP observation.
        dump(output/'candidate_changes.json',changes); dump(output/'decisions_before_oracle.json',rows)
        for name,dest in candidates.items():
            try:
                obs,ms=_observe_in_subprocess(dest); raw[name]={'raw':obs,'claims':observations(obs),'elapsed_ms':ms}
            except (RuntimeError, subprocess.TimeoutExpired, ValueError) as exc:
                raw[name]={'error':str(exc),'claims':{k:None for k in observations(baseline)}}
            dump(output/'independent_http_observations.json',raw)
        for r in rows: r['observed_pass']=raw[r['case']]['claims'][r['obligation']]
    with (output/'robustness_decisions.csv').open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    summary=[]
    for policy in POLICIES:
        for cls in sorted({r['inventory_class'] for r in rows}):
            group=[r for r in rows if r['policy']==policy and r['inventory_class']==cls]
            reused=sum(r['reuse'] for r in group); bad=sum(r['reuse'] and r['observed_pass'] is False for r in group); unknown=sum(r['reuse'] and r['observed_pass'] is None for r in group)
            failing=sum(r['observed_pass'] is False for r in group)
            summary.append({'policy':policy,'inventory_class':cls,'decisions':len(group),'reuse':reused,'contradicted_reuse':bad,'indeterminate_reuse':unknown,'observed_failing':failing,'observed_passing':sum(r['observed_pass'] is True for r in group),'indeterminate_observations':sum(r['observed_pass'] is None for r in group),'passing_reused':sum(r['reuse'] and r['observed_pass'] is True for r in group),'passing_withheld':sum(not r['reuse'] and r['observed_pass'] is True for r in group),'detected_omissions':sum(bool(r['missing_static']) for r in group),'mean_validation_ns':sum(r['validation_ns'] for r in group)/len(group),'contradicted_per_reuse':bad/reused if reused else None,'contradicted_per_failing':bad/failing if failing else None})
    dump(output/'robustness_summary.json',{'freeze_commit':FREEZE,'upstream_commit':COMMIT,'cases':list(CASES),'scope':'source-only diagnostic policies; fixed declared context, not measured context approval; conservative policy always abstains because coverage unestablished','summary':summary})
    print(json.dumps(summary,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--cache',type=Path,required=True); p.add_argument('--output',type=Path,required=True); p.add_argument('--frozen',type=Path,default=Path('configs/revision_v16/r1_c3')); a=p.parse_args(); run(a.cache,a.frozen,a.output)
