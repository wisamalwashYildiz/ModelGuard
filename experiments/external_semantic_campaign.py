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
from experiments.external_semantic_preservation import certificate, decision, digest_object, imported_closure

POLICIES = ('full_executable_reassessment', 'whole_application_identity',
            'dependency_based_selection', 'modelguard_conditional_transfer',
            'hybrid_observed_dependency_selection', 'modelguard_scoped_semantic_transfer',
            'matched_scoped_byte_identity')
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

# Post-diagnostic extension: add two fixed cases per application.
CASES['PhishGuard'] += [
 ('semantic_branch_inversion', PG, 'label = "PHISHING" if prediction == 1 else "LEGITIMATE"', 'label = "LEGITIMATE" if not (prediction == 1) else "PHISHING"'),
 ('incorrect_branch_inversion', PG, 'label = "PHISHING" if prediction == 1 else "LEGITIMATE"', 'label = "PHISHING" if not (prediction == 1) else "LEGITIMATE"')]
CASES['MLflow'] += [
 ('semantic_branch_inversion', ML, 'status = 200 if health else 404', 'status = 404 if not health else 200'),
 ('incorrect_branch_inversion', ML, 'status = 200 if health else 404', 'status = 200 if not health else 404')]


def special_state(root, spec):
    """Check actual checkout representation, not just the Git object ID.

    A submodule must be absent/empty. A link must match its committed target;
    a Windows Git regular-file stub is also recorded explicitly.
    """
    out={}
    for rel, meta in spec.get('special_git_entries',{}).items():
        path=root/rel
        if meta['mode']=='160000':
            if path.is_symlink() or (path.exists() and (not path.is_dir() or any(path.iterdir()))):
                raise ValueError('Populated or unexpected submodule: '+rel)
            out[rel]='unpopulated_submodule'
        else:
            target=meta['target'].replace('\\','/')
            if path.is_symlink():
                if os.readlink(path).replace('\\','/')!=target:
                    raise ValueError('Symbolic link target mismatch: '+rel)
                if not path.resolve().is_relative_to(root.resolve()):
                    raise ValueError('External symlink target: '+rel)
                out[rel]='symlink:'+target
            elif path.is_file() and path.read_bytes()==meta['target'].encode('utf-8'):
                out[rel]='git_stub:'+target
            else:
                raise ValueError('Unverified symbolic-link representation: '+rel)
    return out


def scoped_certificates(root,work,delta,original,candidate,allowed_file):
    out={}
    for rel in delta:
        if rel not in original or rel not in candidate: continue
        if rel=='README.md':
            # Explicit assumption: no runtime loading/introspection of README.
            out[rel]='DOCUMENTATION_ONLY'
        elif rel.endswith('.py') and rel==allowed_file:
            result=certificate((root/rel).read_text(encoding='utf-8'),
                               (work/rel).read_text(encoding='utf-8'),True)
            if result: out[rel]=result
    return out


def tree_modes(root):
    result={}
    for item in git(root,'ls-tree','-rz','HEAD').split(b'\0'):
        if item:
            meta,raw=item.split(b'\t',1)
            result[raw.decode('utf-8')]=meta.decode().split()[0]
    return result


def runtime_fingerprint(py):
    # Record actual installed bytes, not just package version strings.
    command="import sys,sysconfig,platform,json; print(json.dumps({'version':sys.version,'platform':platform.platform(),'base_executable':sys._base_executable,'purelib':sysconfig.get_path('purelib'),'platlib':sysconfig.get_path('platlib')}))"
    info=json.loads(subprocess.check_output([str(py),'-B','-c',command],text=True))
    roots=sorted({info.pop('purelib'),info.pop('platlib')})
    base_exe=Path(info.pop('base_executable'))
    info['base_executable_sha256']=sha(base_exe)
    entries=[]
    for i,folder in enumerate(roots):
        folder=Path(folder)
        for current,dirs,files in os.walk(folder,followlinks=False):
            current=Path(current)
            for name in sorted(dirs+files):
                p=current/name
                rel=f'{i}/'+p.relative_to(folder).as_posix()
                if p.is_symlink():
                    target=p.resolve()
                    if not target.is_relative_to(folder.resolve()):
                        raise ValueError('External package symlink: '+rel)
                    entries.append((rel,'symlink:'+os.readlink(p)))
                elif p.is_file():
                    entries.append((rel,sha(p)))
    info['installed_file_count']=len(entries)
    info['installed_tree_sha256']=digest_object(sorted(entries))
    return info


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

def run(base, runtime, config, output, prior):
    output.mkdir(parents=True,exist_ok=False)
    verify_manifest(config,'PROTOCOL-SHA256.txt'); verify_manifest(config,'INVENTORY-SHA256.txt')
    inv=read(config/'obligation_inventory.json')['applications']
    prior_rows=read(prior/'campaign'/'independent_observations.json')
    prior_map={(r['application'],r['case']):r.get('checks',{}) for r in prior_rows}
    if len(prior_map)!=24: raise ValueError('Expected 24 prior cases')
    rows=[]; decisions=[]; observations=[]; case_records=[]; paired=[]
    # Freeze exact scenario specification before any candidate execution.
    write(output/'scenario_specification.json',CASES)
    write(output/'followup_protocol.json', {'id':'MG-V16-R1C4-P02', 'prior':'MG-V16-R1C4-P01',
        'post_diagnostic':True, 'cases_per_application':14, 'obligations_per_application':6,
        'policies':POLICIES, 'scope':'conditional finite-probe preservation, full tracked tree',
        'assumptions':['trusted interpreter and standard library; installed package bytes checked before and after campaign, no transient changes',
        'no runtime source or README introspection or source-location-dependent behavior',
        'no external state or untracked runtime code influencing functional probe outcomes',
        'fixed locally trained model and request inputs; no network-dependent behavior',
        'resource, timing, logging text and source-location differences outside obligations'],
        'trace_policy':'diagnostic; no completeness claim',
        'coverage':'full tracked tree with verified special-entry representation; conditional, not universal',
        'original_diagnostic_preserved':True})
    for name,spec in inv.items():
        root=base/name; revision=spec['commit']; original=spec['repository_fingerprints']
        if git(root,'rev-parse','HEAD').decode().strip()!=revision: raise ValueError(name+' revision')
        if snapshot(root)!=original: raise ValueError(name+' original source identity')
        original_modes=tree_modes(root)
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
        package_bytes=runtime_fingerprint(py)
        work=base/('c4p02-'+output.parent.name+'-'+prefix)
        git(root,'worktree','add','--detach',str(work),revision)
        try:
            if snapshot(work)!=original: raise ValueError(name+' worktree differs from frozen bytes')
            worker=Path(__file__).with_name('external_semantic_worker.py').resolve()
            env=os.environ.copy(); env.pop('PYTHONPATH',None); env['PYTHONDONTWRITEBYTECODE']='1'; env['MLFLOW_ENABLE_TELEMETRY']='false'; env.pop('MG_REFERENCE_TRACE',None)
            # Separate process for baseline verification and every candidate.
            def observe(case, trace=False):
                dest=output/(prefix+'_'+case+'.json')
                try:
                    proc=subprocess.run([str(py),str(worker),name,str(work),str(model),str(config/(prefix+'_baseline.json')),str(dest)],cwd=work,env={**env,'MG_REFERENCE_TRACE':'1' if trace else '0'},capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=180)
                    (output/(prefix+'_'+case+'.log')).write_text(proc.stdout+'\n'+proc.stderr,encoding='utf-8')
                    if proc.returncode or not dest.exists(): return {'checks':{},'error':f'worker exit {proc.returncode}'}
                    return read(dest)
                except subprocess.TimeoutExpired:
                    return {'checks':{},'error':'worker timeout'}
            base_obs=observe('baseline_recheck',trace=True)
            if set(base_obs.get('checks',{}))!=set(spec['obligations']) or not all(base_obs['checks'].values()): raise ValueError(name+' baseline recheck failed; inspect logs')
            plain=observe('baseline_untraced')
            if plain.get('checks')!=base_obs['checks']: raise ValueError('Trace/untraced baseline disagreement')
            reference_special=special_state(work,spec)
            if reference_special!=special_state(root,spec): raise ValueError('Baseline special-entry representation differs')
            observed_inventory={}
            for oid in spec['obligations']:
                traced=set(base_obs['trace_prefixes'][oid]) | set(base_obs['import_origins'].values()) | set(base_obs.get('opened_repository_paths',[]))
                closure, unresolved=imported_closure(root,traced,original)
                observed_inventory[oid]={'files':closure,'unresolved':unresolved,'coverage_established':False}
            write(output/(prefix+'_hybrid_inventory.json'),observed_inventory)
            context_record={'model':spec['model_fingerprints'],'packages':sorted(package_lines),
                'interpreter_sha256':sha(py),'worker_sha256':sha(worker),'runtime_fingerprint':package_bytes,
                'probe_reference_sha256':sha(config/(prefix+'_baseline.json')),
                'environment_sha256':digest_object(env),'special_entries':reference_special}
            approval={'protocol':'MG-V16-R1C4-P02','application':name,'revision':revision,
                'repository_sha256':digest_object(original),'context':context_record,
                'baseline_observation_sha256':sha(output/(prefix+'_baseline_recheck.json')),
                'untraced_observation_sha256':sha(output/(prefix+'_baseline_untraced.json')),
                'approved_obligations':sorted(k for k,v in base_obs['checks'].items() if v is True)}
            approval_id=digest_object(approval)
            write(output/(prefix+'_approval.json'),{'record':approval,'sha256':approval_id})
            for case,rel,old,new in CASES[name]:
                git(work,'reset','--hard',revision)
                git(work,'clean','-fdx')  # only the disposable detached worktree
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
                mode_delta=changed(original_modes,tree_modes(work))
                repo_delta=sorted(set(changed(original,candidate))|set(mode_delta))
                # New paths in declared source scope count as changes, too.
                prefixes=('app/','src/phishguard/') if name=='PhishGuard' else ('mlflow/',)
                dep_delta=[p for p in repo_delta if p in spec['shared_source_inventory'] or p.startswith(prefixes) or p in ('pyproject.toml','setup.py','setup.cfg','uv.lock') or p.startswith('requirements')]
                preserved=[]
                for p in dep_delta:
                    if p.endswith('.py') and p in original and p in candidate and (root/p).is_file() and (work/p).is_file():
                        if ast_equal((root/p).read_text(encoding='utf-8'),(work/p).read_text(encoding='utf-8')): preserved.append(p)
                context_ok=model_hashes(model)==spec['model_fingerprints']
                # Full-tree verification covers all tracked file bytes, with a
                # separate physical representation check for special Git entries.
                try:
                    boundary_ok=special_state(work,spec)==reference_special
                except (ValueError,OSError):
                    boundary_ok=False
                # Untracked files (including ignored files) cannot silently
                # enter the authorization boundary.
                boundary_ok=boundary_ok and not git(work,'ls-files','--others','-z')
                stored=read(output/(prefix+'_approval.json'))
                binding_ok=(stored['sha256']==approval_id and digest_object(stored['record'])==approval_id and digest_object(approval)==approval_id and
                    sha(output/(prefix+'_baseline_untraced.json'))==approval['untraced_observation_sha256'] and
                    sha(output/(prefix+'_baseline_recheck.json'))==approval['baseline_observation_sha256'] and
                    sha(config/(prefix+'_baseline.json'))==context_record['probe_reference_sha256'] and
                    sha(worker)==context_record['worker_sha256'])
                context_ok=context_ok and sha(py)==context_record['interpreter_sha256'] and digest_object(env)==context_record['environment_sha256']
                certificates=scoped_certificates(root,work,repo_delta,original,candidate,PG if name=='PhishGuard' else ML)
                for p in mode_delta: certificates.pop(p,None)
                if 'README.md' in base_obs.get('opened_repository_paths',[]): certificates.pop('README.md',None)
                case_records.append({'application':name,'case':case,'revision':actual_revision,'repository_changes':repo_delta,'mode_changes':mode_delta,'dependency_changes':dep_delta,'ast_equal_files':preserved,'context_model_unchanged':context_ok,'scope_boundary_verified':boundary_ok,'binding_verified':binding_ok,'certificates':certificates,'approval_id':approval_id})
                current=[]
                for oid,o in spec['obligations'].items():
                    policies,eligible=policy_decisions(repo_delta,dep_delta,preserved,o['coverage_established'],o['baseline_passed'] and baseline['checks'][oid],binding_ok,context_ok)
                    hybrid=observed_inventory[oid]
                    # Include config and packaging declarations in every inventory.
                    dep=set(hybrid['files']) | {p for p in original if p in ('pyproject.toml','setup.py','setup.cfg','uv.lock','app/config.py') or p.startswith('requirements')}
                    policies[POLICIES[4]]=bool(context_ok and binding_ok and boundary_ok and not hybrid['unresolved'] and not (set(repo_delta)&dep) and not any(p not in original or p not in candidate for p in dep_delta))
                    status=decision(approved=oid in approval['approved_obligations'],binding=binding_ok,context=context_ok,boundary=boundary_ok,repo_delta=repo_delta,certificates=certificates)
                    policies[POLICIES[5]]=status=='REUSED_CONDITIONAL'
                    policies[POLICIES[6]]=decision(approved=oid in approval['approved_obligations'],binding=binding_ok,context=context_ok,boundary=boundary_ok,repo_delta=repo_delta,certificates={p:c for p,c in certificates.items() if c=='DOCUMENTATION_ONLY'})=='REUSED_CONDITIONAL'
                    for policy,reuse in policies.items():
                        current.append({'application':name,'case':case,'obligation':oid,'policy':policy,'reuse':reuse,'conditional_preservation_eligible':eligible and context_ok,'coverage_established':o['coverage_established'],'scoped_boundary_verified':bool(boundary_ok),'scoped_decision':status if policy==POLICIES[5] else '', 'approval_id':approval_id})
                elapsed=time.perf_counter_ns()-start
                for d in current: d['case_assessment_ns']=elapsed
                decisions.extend(current)
                write(output/'decisions_before_oracle.json',decisions)
                write(output/'case_changes.json',case_records)
                obs=observe(case)
                if model_hashes(model)!=spec['model_fingerprints']: raise ValueError('Model changed during observation')
                if snapshot(work)!=candidate: raise ValueError('Tracked source changed during observation')
                if (name,case) in prior_map:
                    paired.append({'application':name,'case':case,'prior':prior_map[name,case],'followup':obs.get('checks',{}),'same':prior_map[name,case]==obs.get('checks',{})})
                observations.append({'application':name,'case':case,**obs})
                for d in current:
                    outcome=obs.get('checks',{}).get(d['obligation'])
                    rows.append({**d,'observed':outcome,'contradicted_reuse':d['reuse'] and outcome is False})
                write(output/'independent_observations.json',observations)
                print(name,case,'pass',sum(v is True for v in obs.get('checks',{}).values()),flush=True)
                # Return to baseline before deriving the next genuine parent.
                git(work,'reset','--hard',revision)
            after=subprocess.check_output([str(py),'-m','pip','list','--format=freeze'],text=True).splitlines()
            if sorted(after)!=sorted(package_lines): raise ValueError(name+' package drift during run')
            if runtime_fingerprint(py)!=package_bytes: raise ValueError(name+' installed runtime bytes changed during run')
            if snapshot(root)!=original or tree_modes(root)!=original_modes: raise ValueError(name+' original tree changed during run')
            write(output/(prefix+'_runtime_integrity.json'), {'before':package_bytes,'after_verified':True})
        finally:
            git(root,'worktree','remove','--force',str(work))
    with (output/'decisions.csv').open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    summary=[]
    for app in inv:
        for policy in POLICIES:
            r=[d for d in rows if d['application']==app and d['policy']==policy]
            summary.append({'application':app,'policy':policy,'decisions':len(r),'passing':sum(d['observed'] is True for d in r),'failing':sum(d['observed'] is False for d in r),'indeterminate':sum(d['observed'] is None for d in r),'reused':sum(d['reuse'] for d in r),'passing_reused':sum(d['reuse'] and d['observed'] is True for d in r),'passing_withheld':sum(not d['reuse'] and d['observed'] is True for d in r),'contradicted_reuse':sum(d['contradicted_reuse'] for d in r),'required_reassessments':sum(not d['reuse'] for d in r),'reused_indeterminate':sum(d['reuse'] and d['observed'] is None for d in r),'conditional_preservation_eligible':sum(d['conditional_preservation_eligible'] for d in r)})
    write(output/'paired_observation_comparison.json',paired)
    write(output/'summary.json',summary)
    print(json.dumps(summary,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for key in ('base','runtime','config','output','prior'): p.add_argument('--'+key,type=Path,required=True)
    run(**vars(p.parse_args()))
