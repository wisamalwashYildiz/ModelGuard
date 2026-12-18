"""Cross-application diagnostic evaluation under MG-V16-R1C4-P01."""
import argparse
import ast
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

POLICIES = ('full_executable_reassessment', 'whole_application_identity',
            'dependency_based_selection', 'modelguard_conditional_transfer')
PG = 'app/routes.py'
ML = 'mlflow/pyfunc/scoring_server/__init__.py'
# Each replacement must match precisely once in the pinned source.
CASES = {
 'PhishGuard': [
 ('unchanged', None, None, None),
 ('documentation', 'README.md', None, '\n<!-- ModelGuard controlled documentation edit -->\n'),
 ('source_comment', PG, None, '\n# ModelGuard controlled comment\n'),
 ('parenthesized_decision', PG, 'label = "PHISHING" if prediction == 1 else "LEGITIMATE"', 'label = "PHISHING" if (prediction == 1) else "LEGITIMATE"'),
 ('health_regression', PG, '"status": "ok" if model_loaded else "degraded",', '"status": "ok",'),
 ('invalid_input_regression', PG, 'return url, "URL must not be empty."', 'return url, None'),
 ('label_regression', PG, 'label = "PHISHING" if prediction == 1 else "LEGITIMATE"', 'label = "LEGITIMATE" if prediction == 1 else "PHISHING"'),
 ('configuration_change', 'app/config.py', 'MAX_BATCH_SIZE: int = 50', 'MAX_BATCH_SIZE: int = 100'),
 ('unsupported_expression', PG, 'label = "PHISHING" if prediction == 1 else "LEGITIMATE"', 'label = str("PHISHING" if prediction == 1 else "LEGITIMATE")'),
 ('missing_model_status', PG, 'return jsonify({"error": str(exc)}), 503', 'return jsonify({"error": str(exc)}), 409'),
 ('genuine_parent', None, None, None),
 ('genuine_formatting_predecessor', None, None, None)],
 'MLflow': [
 ('unchanged', None, None, None),
 ('documentation', 'README.md', None, '\n<!-- ModelGuard controlled documentation edit -->\n'),
 ('source_comment', ML, None, '\n# ModelGuard controlled comment\n'),
 ('parenthesized_health', ML, 'status = 200 if health else 404', 'status = 200 if (health) else 404'),
 ('health_regression', ML, 'status = 200 if health else 404', 'status = 503 if health else 404'),
 ('invalid_input_status', ML, 'status_code=e.get_http_status_code(),', 'status_code=200,'),
 ('output_regression', ML, '{"predictions": predictions, **(metadata or {})}', '{"incorrect_predictions": predictions, **(metadata or {})}'),
 ('configuration_change', ML, 'timeout = MLFLOW_SCORING_SERVER_REQUEST_TIMEOUT.get()', 'timeout = 0'),
 ('unsupported_expression', ML, 'status = 200 if health else 404', 'status = int(200) if health else 404'),
 ('unsupported_content_status', ML, 'f" Got \'{content_type}\'."\n            ),\n            status=415,', 'f" Got \'{content_type}\'."\n            ),\n            status=200,'),
 ('genuine_parent', None, None, None),
 ('genuine_grandparent', None, None, None)]}

def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda: f.read(1048576), b''):
            h.update(b)
    return h.hexdigest()

def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))

def write(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True), encoding='utf-8')

def git(root, *args):
    return subprocess.check_output(['git','-C',str(root),*args])

def verify_manifest(config, name):
    for line in (config/name).read_text(encoding='utf-8-sig').splitlines():
        expected, filename = line.split(None, 1)
        if sha(config/filename) != expected:
            raise ValueError(f'Integrity failure: {filename}')

def snapshot(root):
    result = {}
    for item in git(root,'ls-tree','-rz','HEAD').split(b'\0'):
        if not item: continue
        meta, raw = item.split(b'\t',1)
        mode, _, oid = meta.decode().split()
        rel = raw.decode('utf-8')
        result[rel] = (f'git-object:{mode}:{oid}' if mode in ('120000','160000') else sha(root/rel))
    return result

def changed(a,b):
    return sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))

def ast_equal(a,b):
    try:
        return ast.dump(ast.parse(a),include_attributes=False) == ast.dump(ast.parse(b),include_attributes=False)
    except (SyntaxError,ValueError):
        return False

def mutate(text, old, new):
    if old is None: return text+new
    if text.count(old) != 1: raise ValueError(f'Mutation anchor count {text.count(old)}: {old}')
    return text.replace(old,new,1)

def policy_decisions(repo_changes, dep_changes, ast_preserved, coverage, approved, binding, context):
    # Shared source boundary, not a claim of complete obligation-specific call graphs.
    eligible = not dep_changes or set(dep_changes) <= set(ast_preserved)
    return {
        POLICIES[0]: False,
        POLICIES[1]: not repo_changes and context,
        POLICIES[2]: not dep_changes and context,
        POLICIES[3]: approved and binding and context and coverage and eligible,
    }, eligible

def model_hashes(path):
    return {path.name:sha(path)} if path.is_file() else {p.relative_to(path).as_posix():sha(p) for p in sorted(path.rglob('*')) if p.is_file()}

def run(base, runtime, config, output):
    output.mkdir(parents=True,exist_ok=False)
    verify_manifest(config,'PROTOCOL-SHA256.txt'); verify_manifest(config,'INVENTORY-SHA256.txt')
    inv=read(config/'obligation_inventory.json')['applications']
    rows=[]; decisions=[]; observations=[]; case_records=[]
    # Freeze exact scenario specification before any candidate execution.
    write(output/'scenario_specification.json',CASES)
    for name,spec in inv.items():
        root=base/name; revision=spec['commit']; original=spec['repository_fingerprints']
        if git(root,'rev-parse','HEAD').decode().strip()!=revision: raise ValueError(name+' revision')
        if snapshot(root)!=original: raise ValueError(name+' original source identity')
        prefix='phishguard' if name=='PhishGuard' else 'mlflow'
        baseline=read(config/(prefix+'_baseline.json'))
        model=runtime/name/('qualification_model.joblib' if name=='PhishGuard' else 'qualification_model')
        if model_hashes(model)!=spec['model_fingerprints']: raise ValueError(name+' model identity')
        for filename,expected in spec['qualification_artifact_fingerprints'].items():
            if sha(runtime/name/filename)!=expected: raise ValueError(name+' qualification artifact '+filename)
        py=base/('venv-'+prefix)/('Scripts/python.exe' if os.name=='nt' else 'bin/python')
        package_lines=subprocess.check_output([str(py),'-m','pip','list','--format=freeze'],text=True).splitlines()
        frozen=(config/(prefix+'_packages.txt')).read_text(encoding='utf-8-sig').splitlines()
        if sorted(x.lower() for x in package_lines if x.strip())!=sorted(x.lower() for x in frozen if x.strip()): raise ValueError(name+' package drift')
        work=base/('c4-'+output.name+'-'+prefix)
        git(root,'worktree','add','--detach',str(work),revision)
        try:
            if snapshot(work)!=original: raise ValueError(name+' worktree differs from frozen bytes')
            worker=Path(__file__).with_name('external_application_worker.py').resolve()
            env=os.environ.copy(); env.pop('PYTHONPATH',None); env['PYTHONDONTWRITEBYTECODE']='1'; env['MLFLOW_ENABLE_TELEMETRY']='false'
            # Separate process for baseline verification and every candidate.
            def observe(case):
                dest=output/(prefix+'_'+case+'.json')
                try:
                    proc=subprocess.run([str(py),str(worker),name,str(work),str(model),str(config/(prefix+'_baseline.json')),str(dest)],cwd=work,env=env,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=180)
                    (output/(prefix+'_'+case+'.log')).write_text(proc.stdout+'\n'+proc.stderr,encoding='utf-8')
                    if proc.returncode or not dest.exists(): return {'checks':{},'error':f'worker exit {proc.returncode}'}
                    return read(dest)
                except subprocess.TimeoutExpired:
                    return {'checks':{},'error':'worker timeout'}
            base_obs=observe('baseline_recheck')
            if set(base_obs.get('checks',{}))!=set(spec['obligations']) or not all(base_obs['checks'].values()): raise ValueError(name+' baseline recheck failed; inspect logs')
            for case,rel,old,new in CASES[name]:
                git(work,'reset','--hard',revision)
                actual_revision=revision
                if case.startswith('genuine_'):
                    target={'genuine_parent':'HEAD~1','genuine_grandparent':'HEAD~2','genuine_formatting_predecessor':'8be5bcef3c616cc0f0597e9ccb49cfcc87398a7e^'}[case]
                    actual_revision=git(work,'rev-parse',target).decode().strip()
                    git(work,'checkout','--detach',actual_revision)
                elif rel:
                    path=work/rel
                    text=path.read_text(encoding='utf-8')
                    modified=mutate(text,old,new)
                    if rel.endswith('.py'): ast.parse(modified)
                    # Preserve original checkout newline convention.
                    newline='\r\n' if b'\r\n' in path.read_bytes() else '\n'
                    with path.open('w',encoding='utf-8',newline=newline) as f: f.write(modified)
                start=time.perf_counter_ns()
                candidate=snapshot(work)
                repo_delta=changed(original,candidate)
                # New paths in declared source scope count as changes, too.
                prefixes=('app/','src/phishguard/') if name=='PhishGuard' else ('mlflow/',)
                dep_delta=[p for p in repo_delta if p in spec['shared_source_inventory'] or p.startswith(prefixes) or p in ('pyproject.toml','setup.py','setup.cfg','uv.lock') or p.startswith('requirements')]
                preserved=[]
                for p in dep_delta:
                    if p.endswith('.py') and p in original and p in candidate and (root/p).is_file() and (work/p).is_file():
                        if ast_equal((root/p).read_text(encoding='utf-8'),(work/p).read_text(encoding='utf-8')): preserved.append(p)
                context_ok=model_hashes(model)==spec['model_fingerprints']
                case_records.append({'application':name,'case':case,'revision':actual_revision,'repository_changes':repo_delta,'dependency_changes':dep_delta,'ast_equal_files':preserved,'context_model_unchanged':context_ok})
                current=[]
                for oid,o in spec['obligations'].items():
                    policies,eligible=policy_decisions(repo_delta,dep_delta,preserved,o['coverage_established'],o['baseline_passed'] and baseline['checks'][oid],True,context_ok)
                    for policy,reuse in policies.items():
                        current.append({'application':name,'case':case,'obligation':oid,'policy':policy,'reuse':reuse,'conditional_preservation_eligible':eligible and context_ok,'coverage_established':o['coverage_established']})
                elapsed=time.perf_counter_ns()-start
                for d in current: d['case_assessment_ns']=elapsed
                decisions.extend(current)
                write(output/'decisions_before_oracle.json',decisions)
                write(output/'case_changes.json',case_records)
                obs=observe(case)
                observations.append({'application':name,'case':case,**obs})
                for d in current:
                    outcome=obs.get('checks',{}).get(d['obligation'])
                    rows.append({**d,'observed':outcome,'contradicted_reuse':d['reuse'] and outcome is False})
                write(output/'independent_observations.json',observations)
                print(name,case,'pass',sum(v is True for v in obs.get('checks',{}).values()),flush=True)
                # Return to baseline before deriving the next genuine parent.
                git(work,'reset','--hard',revision)
        finally:
            git(root,'worktree','remove','--force',str(work))
    with (output/'decisions.csv').open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    summary=[]
    for app in inv:
        for policy in POLICIES:
            r=[d for d in rows if d['application']==app and d['policy']==policy]
            summary.append({'application':app,'policy':policy,'decisions':len(r),'passing':sum(d['observed'] is True for d in r),'failing':sum(d['observed'] is False for d in r),'indeterminate':sum(d['observed'] is None for d in r),'reused':sum(d['reuse'] for d in r),'passing_reused':sum(d['reuse'] and d['observed'] is True for d in r),'passing_withheld':sum(not d['reuse'] and d['observed'] is True for d in r),'contradicted_reuse':sum(d['contradicted_reuse'] for d in r),'required_reassessments':sum(not d['reuse'] for d in r),'conditional_preservation_eligible':sum(d['conditional_preservation_eligible'] for d in r)})
    write(output/'summary.json',summary)
    print(json.dumps(summary,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for key in ('base','runtime','config','output'): p.add_argument('--'+key,type=Path,required=True)
    run(**vars(p.parse_args()))
