"""Deterministic scenario analysis, not a measured production benchmark."""
import argparse, csv, hashlib, json, zipfile
from pathlib import Path
from fractions import Fraction as F

POLICIES = {'full_executable_reassessment': (0,0,0,0),
 'hybrid_observed_dependency_selection': (15,.1,30,.1),
 'matched_scoped_byte_identity': (15,.1,30,.1),
 'modelguard_scoped_semantic_transfer': (30,.25,60,.2)}

def load_counts(archive):
    with zipfile.ZipFile(archive) as z:
        names = {n.replace('\\','/'):n for n in z.namelist() if not n.endswith('/')}
        manifest = z.read(names['ARTIFACT-SHA256.txt']).decode('utf-8-sig')
        verified = 0
        for line in manifest.splitlines():
            if not line.strip(): continue
            sha, rel = line.split(maxsplit=1)
            assert hashlib.sha256(z.read(names[rel.replace('\\','/')])).hexdigest().lower() == sha.lower(), rel
            verified += 1
        rows = json.loads(z.read(names['campaign/summary.json']).decode('utf-8-sig'))
    counts = {}
    for policy in POLICIES:
        subset = [r for r in rows if r['policy']==policy]
        assert len(subset)==2 and {r['application'] for r in subset}=={'PhishGuard','MLflow'}
        n = sum(r['decisions'] for r in subset); reused = sum(r['reused'] for r in subset)
        assert n==168 and reused+sum(r['required_reassessments'] for r in subset)==n
        assert all(r['contradicted_reuse']==0 and r['reused_indeterminate']==0 for r in subset)
        counts[policy] = (n,reused)
    return counts,verified

def estimate(n, r, policy, manual=5, retained_review=.5, machine_seconds=10, labor_rate=60, compute_rate=1, overhead_scale=1):
    if n<=0 or not 0<=r<=1 or min(manual,retained_review,machine_seconds,labor_rate,compute_rate,overhead_scale)<0: raise ValueError('invalid assumptions')
    fixed, per, machine_fixed, machine_per = POLICIES[policy]
    if policy=='full_executable_reassessment' and r!=0: raise ValueError('full cannot reuse')
    reused=n*r; reassess=n-reused
    labor=reassess*manual+reused*retained_review+overhead_scale*(fixed+n*per)
    machine=reassess*machine_seconds+overhead_scale*(machine_fixed+n*machine_per)
    return {'expected_reused':reused,'expected_reassessed':reassess,'labor_minutes':labor,'machine_seconds':machine,'cost_usd':labor*labor_rate/60+machine*compute_rate/3600}

def run(archive,out):
    counts,verified=load_counts(archive); out.mkdir(parents=True,exist_ok=False)
    rows=[]
    for n in (100,168,1000,10000):
      for manual in (0,1,5,15):
       for scale in (.5,1,2,4):
        for retention in (0,.5,1):
         baseline=estimate(n,0,'full_executable_reassessment',manual=manual,retained_review=retention)['cost_usd']
         for factor in (0,.5,1):
          for p,(total,reused) in counts.items():
           r=float(F(reused,total))*factor
           result=estimate(n,r,p,manual=manual,retained_review=retention,overhead_scale=scale)
           rows.append(dict(workload=n,manual_minutes=manual,retained_review_minutes=retention,overhead_scale=scale,reuse_factor=factor,policy=p,reuse_rate=r,**result,savings_usd=baseline-result['cost_usd'],savings_percent=100*(baseline-result['cost_usd'])/baseline))
    with (out/'sensitivity.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=rows[0]); w.writeheader(); w.writerows(rows)
    central=[r for r in rows if r['manual_minutes']==5 and r['overhead_scale']==1 and r['retained_review_minutes']==.5 and r['reuse_factor']==1]
    (out/'central.json').write_text(json.dumps(central,indent=2),encoding='utf-8')
    (out/'provenance.json').write_text(json.dumps({'archive_sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'verified_manifest_entries':verified,'counts':counts,'assumptions':{'labor_usd_per_hour':60,'compute_usd_per_hour':1,'reassessment_machine_seconds':10,'policy_overhead_fixed_labor_minutes_per_batch':{p:v[0] for p,v in POLICIES.items()},'policy_overhead_labor_minutes_per_item':{p:v[1] for p,v in POLICIES.items()},'policy_overhead_fixed_machine_seconds':{p:v[2] for p,v in POLICIES.items()},'policy_overhead_machine_seconds_per_item':{p:v[3] for p,v in POLICIES.items()}},'interpretation':'Expected workload equivalents; assumed cost inputs, not measured deployment data.'},indent=2),encoding='utf-8')
    print(f'{verified} archive fingerprints verified; {len(rows)} scenario-policy rows generated.')
    for r in central:
        if r['workload']==1000: print(r['policy'],round(r['cost_usd'],2),round(r['savings_percent'],2))

if __name__=='__main__':
    ap=argparse.ArgumentParser(); ap.add_argument('--archive',type=Path,required=True); ap.add_argument('--output',type=Path,required=True); a=ap.parse_args(); run(a.archive,a.output)
