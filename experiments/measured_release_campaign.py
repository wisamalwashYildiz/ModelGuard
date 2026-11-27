"""End-to-end *measured* source / model / configuration claim-reuse campaign.

Every dependency is hashed from actual bytes or recorded effective settings.
Demonstration mutations are researcher-authored. Baseline approvals are NOT
inferred from a test PASS or source equivalence. The default permits reuse of
only the measured model artifact identity; other claims remain NOT_APPROVED.

For a wider, explicitly illustrative demonstration of selective reuse, use
--fixture-approvals (NEVER describe these as real operator approval).
"""
from __future__ import annotations
import argparse,csv,json,time
from hashlib import sha256
from pathlib import Path
from experiments.upstream_api_contract import obtain_upstream,REPOSITORY,COMMIT
from experiments.compositional_certificate_campaign import compositional_variants
from modelguard.source_certificate import FILES
from modelguard.evidence_reuse import OBLIGATIONS
EXPECTED_OFFICIAL_HASHES={
 'train':'bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa',
 'test':'734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559',
}

from modelguard.measured_evidence import (measure_release,verify_measurement,
    evidence_from_approval,transport_approved_claims,source_from_files)


def _json_write(path:Path, data):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(data,indent=2,sort_keys=True,allow_nan=False),encoding='utf-8')


def baseline_data(output:Path,train:str|None,test:str|None,seed:int):
    folder=output/'artifacts';folder.mkdir(parents=True,exist_ok=True)
    model_file=folder/'model_coefficients.json'
    if bool(train)!=bool(test):raise ValueError('--train and --test must be supplied together')
    if train:
        from experiments.unsw_cached_real import train_official
        from scipy.special import expit
        import numpy as np
        z,w,b,y,ntrain,cols,fit=train_official(train,test,seed,include_artifact=True)
        if not set(np.unique(y)).issubset({0,1}):raise ValueError('invalid labels')
        probabilities=expit(z@w+b)
        threshold=.55
        prediction=probabilities>=threshold
        y1=y==1;y0=y==0
        recall=float(np.mean(prediction[y1]));fpr=float(np.mean(prediction[y0]))
        import joblib
        model_file=folder/'fitted_numeric_ids_pipeline.joblib'
        joblib.dump(fit,model_file,compress=0)  # trusted locally fitted pipeline, never unpickle external artifacts
        _json_write(folder/'model_training_provenance.json',{'type':'fitted_numeric_ids_pipeline',
             'feature_names':cols,'weights':w.tolist(),'intercept':b,
             'seed':seed,'train_rows':int(ntrain),'train_csv_sha256':_sha(Path(train))})
        reference=Path(test).resolve()
        authentic=(_sha(Path(train))==EXPECTED_OFFICIAL_HASHES['train'] and
                   _sha(Path(test))==EXPECTED_OFFICIAL_HASHES['test'] and
                   ntrain==175341 and len(y)==82332)
        report={'data_origin':('VERIFIED_UNSW_NB15_ORIGINAL_CSV_SPLIT' if authentic else
                               'USER_SUPPLIED_LABELED_CSV_UNVERIFIED_PROVENANCE'),
             'official_dataset_checksums_verified':bool(authentic),
             'train_rows':int(ntrain),'test_rows':int(len(y)),
             'attack_rows':int(sum(y1)),'normal_rows':int(sum(y0)),
             'features':len(cols),'threshold':threshold,
             'observed_recall':recall,'observed_fpr':fpr,
             'illustrative_absolute_policy_pass':bool(recall>=.6 and fpr<=.4),
             'absolute_thresholds':{'min_recall':.6,'max_fpr':.4},
             'sampling':('full original testing partition' if authentic else 'complete user-supplied test CSV')+'; model fitted only on supplied training CSV',
             'model_note':'The measured joblib artifact includes train-fitted median imputation values, StandardScaler and LogisticRegression; only load from trusted local provenance.'}
    else:
        _json_write(model_file,{'type':'synthetic_smoke_fixture','weights':[1.,-1.],
                                'intercept':-.15,'seed':seed})
        reference=folder/'illustrative_reference.csv'
        reference.write_text('label,f1,f2\n0,0,0\n1,1,0\n',encoding='utf-8')
        report={'data_origin':'SYNTHETIC SMOKE FIXTURE — NOT AUTHENTIC IDS DATA',
                'test_rows':2,'illustrative_absolute_policy_pass':'NOT_EVALUATED'}
    return model_file,reference,report


def _sha(p:Path)->str:
    d=sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):d.update(b)
    return d.hexdigest()


def _candidate_files(root:Path,model:Path,reference:Path,label:Path,error:Path):
    return {'model_artifact':model,'feature_schema':root/'app/schemas.py',
            'http_policy':root/'app/main.py','error_policy':error,
            'reference_set':reference,'label_policy':label}


def _cases(variants):
    cases=[(name,source,{}) for name,source in variants.items()]
    selected=variants['feature_and_decision_rewrite']
    for name,modifier in [
        ('change_model_bytes',{'model':True}),('change_schema_bytes',{'schema':True}),
        ('change_threshold_effective',{'threshold':.65}),('change_http_source',{'http':True}),
        ('change_error_policy_file',{'error':True}),('change_reference_file',{'reference':True}),
        ('change_label_policy_file',{'label':True}),
        ('coordinated_model_threshold_reference',{'model':True,'threshold':.65,'reference':True}),
    ]:cases.append((name,selected,modifier))
    return cases


def run(source_dir='upstream/network-anomaly-detector-pinned',output='results/measured_release',
        *,train=None,test=None,offline=False,fixture_approvals=False,seed=1701):
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    pinned=obtain_upstream(Path(source_dir),offline)
    variants=compositional_variants(Path(source_dir))
    model,reference,metric=baseline_data(out,train,test,seed)
    artifacts=out/'artifacts'
    label=artifacts/'label_policy.json';error=artifacts/'error_policy.json'
    _json_write(label,{'class_0':'normal','class_1':'attack','score_class':1})
    _json_write(error,{'missing_model_status':503,'invalid_threshold':'reject_startup'})
    hardened=variants['hardened']
    source_root=out/'approved_reference_source'
    for name,content in hardened.items():
        path=source_root/name;path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(content,encoding='utf-8')
    baseline_source=source_from_files(source_root,tuple(FILES))
    base_files=_candidate_files(source_root,model,reference,label,error)
    measured_base=measure_release(base_files,threshold=.55)
    # A measured byte identity can be independently checked; the remaining
    # properties require separate policy-owner approval, absent by default.
    approvals={key:(fixture_approvals or key=='model_artifact_identity') for key in OBLIGATIONS}
    approved=evidence_from_approval(baseline_source,measured_base,approvals)
    records=[]
    for name,source,mod in _cases(variants):
        location=out/'candidate_source'/name
        for part,content in source.items():
            path=location/part;path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text(content,encoding='utf-8')
        # Important: re-read actual candidate bytes, not in-memory source dict.
        observed=source_from_files(location,tuple(FILES))
        chosen_model=model;chosen_reference=reference;chosen_label=label;chosen_error=error
        if mod.get('model'):
            if model.suffix=='.joblib':
                import joblib,copy
                chosen_model=artifacts/'altered_model.joblib'
                fit=copy.deepcopy(joblib.load(model))  # only self-generated, trusted artifact
                fit['pipeline'].named_steps['clf'].coef_[0,0]+=.01
                joblib.dump(fit,chosen_model,compress=0)
            else:
                chosen_model=artifacts/'altered_model.json'
                data=json.loads(model.read_text(encoding='utf-8'))
                data['weights'][0]=float(data['weights'][0])+.01
                _json_write(chosen_model,data)
        if mod.get('schema'):
            with (location/'app/schemas.py').open('a',encoding='utf-8') as f:
                f.write('\n# researcher-created schema-file change; must invalidate schema-dependent claims\n')
            observed=source_from_files(location,tuple(FILES))
        if mod.get('http'):
            with (location/'app/main.py').open('a',encoding='utf-8') as f:
                f.write('\n# researcher-created HTTP-source update; conservative invalidation\n')
            observed=source_from_files(location,tuple(FILES))
        if mod.get('reference'):
            chosen_reference=artifacts/'changed_reference.csv'
            chosen_reference.write_text('label,f1,f2\n1,99,99\n',encoding='utf-8')
        if mod.get('label'):
            chosen_label=artifacts/'changed_labels.json'
            _json_write(chosen_label,{'class_0':'attack','class_1':'normal','score_class':1})
        if mod.get('error'):
            chosen_error=artifacts/'changed_error_policy.json'
            _json_write(chosen_error,{'missing_model_status':200,'invalid_threshold':'accept'})
        candidate_files=_candidate_files(location,chosen_model,chosen_reference,chosen_label,chosen_error)
        start=time.perf_counter_ns()
        measured_candidate=measure_release(candidate_files,threshold=mod.get('threshold',.55),
                                          runtime=measured_base.runtime)
        if not verify_measurement(measured_candidate,candidate_files,
                                  threshold=mod.get('threshold',.55),runtime=measured_base.runtime):
            raise RuntimeError('Candidate artifact modified between snapshots')
        if not verify_measurement(measured_base,base_files,threshold=.55,
                                  runtime=measured_base.runtime):
            raise RuntimeError('Reference artifact modified during campaign')
        report=transport_approved_claims(baseline_source,observed,measured_base,measured_candidate,approved)
        duration=(time.perf_counter_ns()-start)/1e6
        records.append({'release':name,'elapsed_ms':round(duration,3),
                        'changed_measured_dependencies':sorted(k for k in measured_base.context if
                            measured_base.context[k]!=measured_candidate.context[k]),
                        'source_pinned_to_actual_files':True,'report':report})
    reused=sum(x['report']['reused'] for x in records)
    invalidated=sum(x['report']['invalidated'] for x in records)
    review=sum(x['report']['review_required'] for x in records)
    not_approved=sum(x['report']['not_approved'] for x in records)
    summary={'version':'1.5.0','repository':REPOSITORY,'pinned_commit':COMMIT,
             'verified_original_source_blobs':pinned,
             'dataset_measurement':metric,'model_artifact_sha256':measured_base.evidence['model_artifact']['sha256'],
             'test_set_sha256':measured_base.evidence['reference_set']['sha256'],
             'evidence_approval_mode':('ILLUSTRATIVE_FIXTURE_NOT_OPERATOR_APPROVED' if fixture_approvals
                                      else 'MODEL_BYTE_IDENTITY_ONLY'),
             'baseline_approvals':approvals,'cases':len(records),'obligations_per_case':len(OBLIGATIONS),
             'claim_decisions':len(records)*len(OBLIGATIONS),'reused':reused,'invalidated':invalidated,
             'review_required':review,'not_approved':not_approved,
             'baseline_dependency_measurements':measured_base.evidence,
             'baseline_effective_threshold':measured_base.threshold,
             'records':records,
             'limitations':['Candidate software mutations are authored for this study, not upstream release history',
                 'No source-independent baseline approval of attack performance or HTTP safety is supplied',
                 'Measurements bind to local files and observed runtime, not deployed executable attestation',
                 'A changed source or dependency may be harmless yet conservatively invalidate a claim',
                 'The stored numeric IDS pipeline still excludes categorical features and is not the upstream model',
                 'Official dataset provenance is claimed only if both pinned SHA256 digests and record counts match',
                 'No general program proof, unseen traffic guarantee or original theorem',
                 'Only comparison to frozen project baselines; no new literature search performed']}
    _json_write(out/'measured_release_summary.json',summary)
    with (out/'measured_release_cases.csv').open('w',newline='',encoding='utf-8') as f:
        writer=csv.writer(f);writer.writerow(['release','source_proof','changed_dependencies',
                                                'reused','invalidated','review_required','not_approved','elapsed_ms'])
        for row in records:
            rep=row['report'];writer.writerow([row['release'],rep['source_proof'],
                ';'.join(row['changed_measured_dependencies']),rep['reused'],rep['invalidated'],
                rep['review_required'],rep['not_approved'],row['elapsed_ms']])
    return {k:summary[k] for k in ['version','dataset_measurement','evidence_approval_mode','cases',
             'claim_decisions','reused','invalidated','review_required','not_approved','limitations']}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-dir',default='upstream/network-anomaly-detector-pinned')
    p.add_argument('--output',default='results/measured_release')
    p.add_argument('--train');p.add_argument('--test');p.add_argument('--seed',type=int,default=1701)
    p.add_argument('--offline',action='store_true')
    p.add_argument('--fixture-approvals',action='store_true',
                   help='Illustrative claims only; must not be presented as operator-approved evidence')
    a=p.parse_args()
    print(json.dumps(run(a.source_dir,a.output,train=a.train,test=a.test,
        offline=a.offline,fixture_approvals=a.fixture_approvals,seed=a.seed),indent=2))

if __name__=='__main__':main()
