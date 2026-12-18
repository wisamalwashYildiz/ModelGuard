import ast
from pathlib import Path
import pytest
from experiments.external_semantic_campaign import CASES, special_state, mutate, scoped_certificates
from experiments.external_semantic_preservation import certificate, decision, imported_closure


def test_design():
    assert len(CASES)==2
    assert all(len(c)==14 and len({x[0] for x in c})==14 for c in CASES.values())

@pytest.mark.parametrize('old,new', [('x = 1 if b else 2','x = 2 if not b else 1'),('x = "A" if p == 1 else "B"','x = "B" if not (p == 1) else "A"')])
def test_inversion(old,new):
    assert ast.dump(ast.parse(old))!=ast.dump(ast.parse(new))
    assert certificate(old,new,True)=='CONDITIONAL_BRANCH_INVERSION'
    assert certificate(old,new,False) is None

@pytest.mark.parametrize('new',['x = 1 if not b else 2','x = 2 if b else 1','x = 2 if not b else 1\ny=7','x = 2 if not c else 1','x = int(1) if b else 2'])
def test_negative(new):
    assert certificate('x = 1 if b else 2',new,True) is None


def test_ast():
    assert certificate('x = 1 if b else 2','x = 1 if (b) else 2 # comment')=='AST_EQUAL'
    assert certificate('x=1','x=') is None


def test_truth_test_once():
    class Probe:
        def __init__(self,v): self.v=v; self.calls=0
        def __bool__(self): self.calls+=1; return self.v
    for v in (True,False):
        b=Probe(v); old=eval('1 if b else 2',{'b':b}); assert b.calls==1
        b=Probe(v); new=eval('2 if not b else 1',{'b':b}); assert b.calls==1 and old==new


def test_gates():
    args=dict(approved=True,binding=True,context=True,boundary=True,repo_delta=['a.py'],certificates={'a.py':'AST_EQUAL'})
    assert decision(**args)=='REUSED_CONDITIONAL'
    for gate in ('approved','binding','context','boundary'):
        assert decision(**{**args,gate:False})!='REUSED_CONDITIONAL'
    assert decision(**{**args,'repo_delta':['a.py','b.py']})=='REVIEW_REQUIRED'
    assert decision(**{**args,'certificates':{'a.py':'UNSUPPORTED'}})=='REVIEW_REQUIRED'


def test_special(tmp_path):
    (tmp_path/'link').write_bytes(b'target')
    (tmp_path/'sub').mkdir()
    spec={'special_git_entries':{'link':{'mode':'120000','target':'target'},'sub':{'mode':'160000'}}}
    assert special_state(tmp_path,spec)=={'link':'git_stub:target','sub':'unpopulated_submodule'}
    (tmp_path/'sub'/'x').write_text('x')
    with pytest.raises(ValueError): special_state(tmp_path,spec)
    (tmp_path/'sub'/'x').unlink(); (tmp_path/'link').write_bytes(b'wrong')
    with pytest.raises(ValueError): special_state(tmp_path,spec)


def test_static_closure(tmp_path):
    (tmp_path/'a.py').write_text('import b\n'); (tmp_path/'b.py').write_text('import c\n'); (tmp_path/'c.py').write_text('x=1\n')
    assert imported_closure(tmp_path,['a.py'],{'a.py','b.py','c.py'})==(['a.py','b.py','c.py'],[])


def test_full_tree_requires_all_changes(tmp_path):
    r=tmp_path/'r'; w=tmp_path/'w'; r.mkdir();w.mkdir()
    (r/'a.py').write_text('x=1');(w/'a.py').write_text('x=(1)');(r/'b.py').write_text('x=1');(w/'b.py').write_text('x=2')
    d={'a.py':'a','b.py':'b'}
    certs=scoped_certificates(r,w,list(d),d,d,'a.py')
    assert certs=={'a.py':'AST_EQUAL'}
    assert decision(approved=True,binding=True,context=True,boundary=True,repo_delta=list(d),certificates=certs)=='REVIEW_REQUIRED'
