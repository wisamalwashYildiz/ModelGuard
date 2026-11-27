import hashlib,io,json,zipfile
import pytest
from experiments.independent_history_audit import (COMMIT_SEQUENCE,CORE,blob_sha,
    _safe_relative,audit_history,verified_snapshot)

def history():
    shas=[s for s,_ in COMMIT_SEQUENCE]
    base={p:hashlib.sha256(p.encode()).hexdigest() for p in CORE}
    base['README.md']='old';base['requirements.txt']='same';base['src/train.py']='same'
    snaps={}
    for i,sha in enumerate(shas):
        cur=dict(base)
        cur['README.md']='commit'+str(i)
        if i>=6:cur['src/train.py']='code2'
        if i>=10:cur['app/inference.py']='new-inference'
        snaps[sha]=cur
    return snaps

def test_historical_transitions_preserve_counts_and_scope():
    res=audit_history(history())
    assert res['history_commits']==12 and res['real_adjacent_transitions']==11
    assert res['independent_source_modification_transitions']==1
    assert res['core_byte_identity_reuse']==10
    assert res['expanded_dependency_identity_reuse']==9
    assert res['approved_end_to_end_security_claims']==0
    assert res['verified_behavioral_equivalences']==0

def test_never_certify_changed_core():
    r=audit_history(history())['records'][9]
    assert r['changed_core_files']==['app/inference.py']
    assert r['core_byte_identity']=='REVIEW_REQUIRED'

def test_missing_core_fails_closed():
    items=history();sha=COMMIT_SEQUENCE[0][0]
    del items[sha]['app/schemas.py']
    r=audit_history(items)['records'][0]
    assert r['core_byte_identity']=='REVIEW_REQUIRED'

def test_invalid_commit_set_fails_closed():
    a=history();a.pop(COMMIT_SEQUENCE[0][0]);
    with pytest.raises(ValueError):audit_history(a)

@pytest.mark.parametrize('path', ['../escape','a/../../b','/absolute','x//y','C:\\windows','C:/windows','x/./z'])
def test_no_unsafe_zip_path(path):
    assert not _safe_relative(path)

def test_blob_sha_matches_git_format():
    payload=b'hello world\n'
    assert blob_sha(payload)==hashlib.sha1(b'blob 12\x00'+payload).hexdigest()

def test_offline_missing_cache_fails_closed(tmp_path):
    with pytest.raises(FileNotFoundError):verified_snapshot(COMMIT_SEQUENCE[0][0],tmp_path,offline=True)

def test_offline_git_tree_tampering_rejected(tmp_path):
    commit=COMMIT_SEQUENCE[0][0]
    tree={'sha':'t','tree':[{'path':'README.md','sha':blob_sha(b'correct'),'type':'blob'}]}
    (tmp_path/(commit+'.tree.json')).write_text(json.dumps({'commit':commit,'tree_sha':'t','tree':tree}))
    with zipfile.ZipFile(tmp_path/(commit+'.zip'),'w') as z:z.writestr('Network-Anomaly-Detector-'+commit+'/README.md',b'evil')
    with pytest.raises(RuntimeError,match='Git blob mismatch'):
        verified_snapshot(commit,tmp_path,offline=True)
