from modelguard.dependency_analysis import analyze
from modelguard.dependency_validation import validate
import pytest

@pytest.fixture
def source(tmp_path):
    a=tmp_path/'app'; a.mkdir(); (a/'__init__.py').write_text('')
    (a/'main.py').write_text('from . import helper\ndef create():\n def health():\n  return helper.f()\n return health\n')
    (a/'helper.py').write_text('from app import leaf\ndef f(): return leaf.x\n')
    (a/'leaf.py').write_text('x=1\n')
    (a/'unused.py').write_text('x=2\n')
    return tmp_path

def test_transitive(source):
    d=analyze(source,'app.main:create.health')
    assert set(d['files'])=={'app/__init__.py','app/main.py','app/helper.py','app/leaf.py'}
    assert d['entry_calls']==['helper.f']
    assert not d['coverage_established']

def test_missing_entry(source):
    with pytest.raises(ValueError): analyze(source,'app.main:create.unknown')

def test_dynamic(source):
    (source/'app/leaf.py').write_text('x=eval("1")')
    assert analyze(source,'app.main:create.health')['unresolved']

def test_missing_import(source):
    (source/'app/leaf.py').write_text('import app.missing')
    assert analyze(source,'app.main:create.health')['unresolved']

def test_validation(source):
    d=analyze(source,'app.main:create.health')
    v=validate(['app/main.py'],d,(),('runtime',))
    assert 'app/leaf.py' in v['missing_static'] and v['missing_context']==['runtime']
    assert v['decision']=='REVIEW_REQUIRED'
    v=validate(d['files'],d,('runtime',),('runtime',))
    assert v['inventory_consistent_with_discovery'] and not v['coverage_established']
