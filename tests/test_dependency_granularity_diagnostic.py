from pathlib import Path
from copy import deepcopy
import json
import pytest
from experiments.dependency_granularity_diagnostic import _anatomy, source_changes, analyze, CASE_SOURCE

SUMMARY = Path(__file__).resolve().parents[1]/'results/decisive_obligation_transfer/decisive_obligation_transfer_summary.json'

def _input():
    data=json.loads(SUMMARY.read_text(encoding='utf8'))
    diffs={k:[] for k in CASE_SOURCE}
    return data,diffs

def test_original_24_records_reconstruct_expected_metrics():
    data,diffs=_input()
    r=analyze(data,diffs)
    assert r['metrics']=={'total':24,'oracle_pass':17,'oracle_fail':7,'reused':8,'unsafe_reuses':0,'withheld_passing':9,'withheld_failing':7}
    assert len(r['withheld_passing_opportunities'])==9

def test_all_oracle_fails_are_withheld():
    data,diffs=_input()
    result=analyze(data,diffs)
    assert all(not x['original_reused'] for x in result['rows'] if not x['observed_pass'])

def test_missing_claim_is_rejected():
    data,diffs=_input()
    data['records'][0]['claims'].pop(next(iter(data['records'][0]['claims'])))
    with pytest.raises(ValueError,match='obligation'):analyze(data,diffs)

def test_duplicate_case_is_rejected():
    data,diffs=_input()
    data['records'][1]['case']=data['records'][0]['case']
    with pytest.raises(ValueError,match='scenario'):analyze(data,diffs)

def test_changed_function_body_is_identified(tmp_path):
    a=tmp_path/'a';b=tmp_path/'b';(a/'app').mkdir(parents=True);(b/'app').mkdir(parents=True)
    for path in ('app/inference.py','app/main.py','app/schemas.py','app/monitoring.py'):
        (a/path).write_text('def health():\n    return 200\n',encoding='utf8')
        (b/path).write_text('def health():\n    return 200\n',encoding='utf8')
    (b/'app/main.py').write_text('def health():\n    return 503\n',encoding='utf8')
    delta=source_changes(a,b)
    changed=[d for d in delta if d['byte_changed']]
    assert len(changed)==1 and changed[0]['changed_functions']==['health']
    assert changed[0]['skeleton_changed'] is False

def test_module_side_effect_is_identified(tmp_path):
    a=tmp_path/'a';b=tmp_path/'b';(a/'app').mkdir(parents=True);(b/'app').mkdir(parents=True)
    for path in ('app/inference.py','app/main.py','app/schemas.py','app/monitoring.py'):
        (a/path).write_text('x=1\n',encoding='utf8');(b/path).write_text('x=1\n',encoding='utf8')
    (b/'app/main.py').write_text('x=1\nprint("changed")\n',encoding='utf8')
    delta=source_changes(a,b)
    assert next(d for d in delta if d['module']=='app/main.py')['skeleton_changed'] is True
