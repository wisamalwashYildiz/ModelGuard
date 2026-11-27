"""Real independent GitHub commit-history audit for the FROZEN ModelGuard v1.5 evaluation.

This tool audits upstream author commits, never researcher-authored mutations.
It does not infer security approval from hashes, tests or semantic certificates.
It verifies each downloaded repository file against the Git tree's Git blob SHA-1.

Offline mode uses previously verified snapshots AND their cached Git trees.
Trust: HTTPS GitHub API, not signed Git commits or runtime attestation.
"""
from __future__ import annotations
import argparse,csv,hashlib,io,json,re,time,urllib.request,zipfile
from pathlib import Path
from typing import Mapping

REPOSITORY='Sukulli/Network-Anomaly-Detector'
COMMIT_SEQUENCE=[
 ('f07eae017909e7073c8bfe4a09c4dcb999f0dbba','Initial network intrusion detection system'),
 ('4a14a15bb430c6c39477f23ae5c3769044ed3e93','Add README screenshots'),
 ('2b72b4135566672ba3f6fccc43b4ca9f06c31a0f','Add UNSW-NB15 dataset citation'),
 ('5029e32f45307404a3d3a762036252ad69ad5274','Add continuous integration workflow'),
 ('d8038cd7439de25d2ebf1f62bcd2eff83b278630','Add MIT license'),
 ('46f61c1c34eea86b3829759d85fd4ab441ff2e7a','Separate runtime and development dependencies'),
 ('6b361f1d3d27cdae30250f45e050941a5b1fe809','Add Ruff code quality checks'),
 ('72d5edd4d9d335976285209d0e665faa2eec5025','Improve repository hygiene checks'),
 ('bd159d9cfa45c7d0d503b3cbbd8023a908de4380','Add project governance documentation'),
 ('d75e28574f3f3ea9459e9ea5fde8614fae1c7a47','Add synthetic ML pipeline tests'),
 ('847cfc3448e49c9eb9da889cd6b404aeff913329','Harden FastAPI service behavior'),
 ('668ae8a83a3c674e0b0019ae48e676951557b4ee','Prepare v0.1.0 release packaging')]
PINNED_BLOBS={'app/inference.py':'dbadf92dcb599c299571c702e45fddb1ad3cd5ea',
'app/schemas.py':'e2b26f7ca5eb0cf8e3aa84b45e508550d5b084a9',
'app/main.py':'8c403566d5d6678a2f00ada4e420905e4e804a16',
'app/monitoring.py':'236985c0a64285ef072a7a75621b101f11054fd9'}
CORE=frozenset(PINNED_BLOBS)

def relevant(path:str)->bool:
    return (path.startswith('app/') or path.startswith('src/') or
            path.startswith('config/') or path.startswith('models/') or
            path.startswith('artifacts/') or path.startswith('data/') or
            path in {'requirements.txt','requirements-dev.txt','pyproject.toml',
                     'Dockerfile','docker-compose.yml','docker-compose.yaml','.python-version'})

def _safe_relative(path:str)->bool:
    # Zip entries must not escape the expected repository root.
    return bool(path and not path.startswith('/') and not path.startswith('\\') and
                all(seg not in ('','..','.') for seg in path.split('/')) and '\\' not in path and ':' not in path)

def _get(url:str)->bytes:
    req=urllib.request.Request(url,headers={'User-Agent':'ModelGuard-independent-validation-v1.5',
                  'Accept':'application/vnd.github+json'})
    with urllib.request.urlopen(req,timeout=50) as resp:
        return resp.read()

def blob_sha(data:bytes)->str:
    return hashlib.sha1(b'blob '+str(len(data)).encode('ascii')+b'\0'+data).hexdigest()

def verified_snapshot(commit:str,cache:Path,offline:bool=False)->dict[str,str]:
    """GitHub commit/tree/ZIP snapshots: verify every regular blob byte by Git SHA-1."""
    if not re.fullmatch(r'[0-9a-f]{40}',commit):raise ValueError('Unpinned commit')
    cache.mkdir(parents=True,exist_ok=True)
    tree_path=cache/(commit+'.tree.json');zip_path=cache/(commit+'.zip')
    if not tree_path.is_file() or not zip_path.is_file():
        if offline:raise FileNotFoundError('Missing offline cache for '+commit)
        # The metadata is intentionally keyed by the exact selected historical commit.
        raw=json.loads(_get(f'https://api.github.com/repos/{REPOSITORY}/commits/{commit}'))
        if raw.get('sha')!=commit:raise RuntimeError('Commit identity mismatch')
        tree_sha=raw['commit']['tree']['sha']
        tree=json.loads(_get(f'https://api.github.com/repos/{REPOSITORY}/git/trees/{tree_sha}?recursive=1'))
        if tree.get('sha')!=tree_sha or tree.get('truncated'):
            raise RuntimeError('Incomplete or inconsistent Git tree')
        zip_bytes=_get(f'https://codeload.github.com/{REPOSITORY}/zip/{commit}')
        # Write temp files only after acquiring BOTH components.
        t_tmp=tree_path.with_suffix('.tree.tmp');z_tmp=zip_path.with_suffix('.zip.tmp')
        t_tmp.write_text(json.dumps({'commit':commit,'tree_sha':tree_sha,'tree':tree},sort_keys=True),encoding='utf-8')
        z_tmp.write_bytes(zip_bytes);t_tmp.replace(tree_path);z_tmp.replace(zip_path)
    raw=json.loads(tree_path.read_text(encoding='utf-8'))
    if raw.get('commit')!=commit or raw['tree']['sha']!=raw['tree_sha'] or raw['tree'].get('truncated'):
        raise RuntimeError('Corrupted cached commit-tree metadata')
    expected={entry['path']:entry['sha'] for entry in raw['tree']['tree'] if entry.get('type')=='blob'}
    if not expected:raise RuntimeError('No repository blobs found')
    with zipfile.ZipFile(zip_path) as z:
        files={}
        for member in z.infolist():
            if member.is_dir():continue
            raw_name=member.filename
            # GitHub ZIP has a repository-specific directory prefix.
            parts=raw_name.split('/',1)
            if len(parts)!=2 or not _safe_relative(parts[1]):
                raise RuntimeError('Unsafe archive member '+repr(raw_name))
            name=parts[1]
            if name in files:raise RuntimeError('Duplicate archive path '+name)
            if name not in expected:raise RuntimeError('Archive contains non-tree blob '+name)
            if member.file_size>60_000_000:raise RuntimeError('Oversized source blob')
            payload=z.read(member)
            if blob_sha(payload)!=expected[name]:
                raise RuntimeError('Git blob mismatch '+commit+' '+name)
            files[name]=hashlib.sha256(payload).hexdigest()
    # All expected git blob files must be contained in downloaded ZIP.
    if set(files)!=set(expected):
        raise RuntimeError('ZIP does not match full Git tree: '+commit)
    if commit==COMMIT_SEQUENCE[-1][0]:
        for name,digest in PINNED_BLOBS.items():
            if expected.get(name)!=digest:raise RuntimeError('Pinned original source SHA mismatch '+name)
    return files

def audit_history(snapshots:Mapping[str,Mapping[str,str]])->dict:
    """Finite source-hash transport only; never treat this as proof of security."""
    ids=[sha for sha,_ in COMMIT_SEQUENCE]
    if set(snapshots)!=set(ids):raise ValueError('History must contain exactly the 12 frozen commits')
    records=[]
    for i in range(1,len(ids)):
        a,b=ids[i-1],ids[i]
        before,after=snapshots[a],snapshots[b]
        changed=sorted(k for k in set(before)|set(after) if before.get(k)!=after.get(k))
        core=sorted(k for k in changed if k in CORE)
        dependencies=sorted(k for k in changed if relevant(k))
        missing_core=sorted(k for k in CORE if k not in before or k not in after)
        # Core-binary evidence can be reused only if the four exact bytes exist and remain the same.
        core_identity=(not core and not missing_core)
        # Broader dependency identity is scope-limited; changes not in the tracked graph
        # (e.g., CI, notebook or tests) are not security-assured.
        dependency_identity=(core_identity and not dependencies)
        records.append({'from':a,'to':b,'to_message':COMMIT_SEQUENCE[i][1],
             'changed_file_count':len(changed),'changed_files':changed,
             'changed_core_files':core,'changed_effective_dependency_files':dependencies,
             'missing_core_files':missing_core,
             'whole_repo_hash_baseline':'CHANGE_DETECTED',
             'core_byte_identity':'REUSE_SCOPED_SOURCE_IDENTITY' if core_identity else 'REVIEW_REQUIRED',
             'expanded_dependency_identity':'REUSE_SCOPED_DEPENDENCY_IDENTITY' if dependency_identity else 'REVIEW_REQUIRED',
             'security_contract_approved':'NOT_ESTABLISHED',
             'behavioral_equivalence':'NOT_ESTABLISHED',
             'real_upstream_commit':True})
    return {'repository':REPOSITORY,'history_commits':len(ids),'real_adjacent_transitions':len(records),
       'whole_repo_exact_reuse':sum(x['whole_repo_hash_baseline']!='CHANGE_DETECTED' for x in records),
       'core_byte_identity_reuse':sum(x['core_byte_identity']=='REUSE_SCOPED_SOURCE_IDENTITY' for x in records),
       'expanded_dependency_identity_reuse':sum(x['expanded_dependency_identity']=='REUSE_SCOPED_DEPENDENCY_IDENTITY' for x in records),
       'independent_source_modification_transitions':sum(bool(x['changed_core_files']) for x in records),
       'verified_behavioral_equivalences':0,'approved_end_to_end_security_claims':0,
       'records':records,'limitations':[
           'Real upstream author commits, not independent organizations or a large release population',
           'GitHub HTTPS and Git blob hashing do not independently authenticate the repository author',
           'Core identity transport is byte identity of four files only, not full service safety',
           'Expanded dependency list is an explicitly scoped conservative heuristic, not a full build dependency proof',
           'Upstream historical model binaries and approval attestations are unavailable',
           'No safety claim is inferred for modified inference or routing code',
           'No full-vs-incremental verifier execution-time superiority is claimed',
           'Frozen literature, no new article or comparison introduced']}

def run(output='results/independent_history',cache='results/upstream_commit_cache',offline=False):
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    snapshots={}
    for sha,_ in COMMIT_SEQUENCE:
        snapshots[sha]=verified_snapshot(sha,Path(cache),offline)
    summary=audit_history(snapshots)
    (out/'independent_history_summary.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
    with (out/'independent_history_transitions.csv').open('w',encoding='utf-8',newline='') as f:
        fieldnames=['from','to','to_message','changed_file_count','changed_core_files',
                    'changed_effective_dependency_files','core_byte_identity','expanded_dependency_identity',
                    'security_contract_approved','behavioral_equivalence']
        w=csv.DictWriter(f,fieldnames=fieldnames);w.writeheader()
        for x in summary['records']:
            w.writerow({k:';'.join(x[k]) if isinstance(x.get(k),list) else x.get(k,'') for k in fieldnames})
    return {k:v for k,v in summary.items() if k!='records'}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',default='results/independent_history')
    p.add_argument('--cache',default='results/upstream_commit_cache')
    p.add_argument('--offline',action='store_true')
    a=p.parse_args();print(json.dumps(run(a.output,a.cache,a.offline),indent=2))

if __name__=='__main__':main()
