from experiments.external_application_campaign import CASES, POLICIES, ast_equal, changed, mutate, policy_decisions
import pytest

def test_design():
    assert len(CASES)==2
    assert all(len(c)==12 and len({x[0] for x in c})==12 for c in CASES.values())
    assert 2*12*6*len(POLICIES)==576

def test_changes():
    assert changed({'a':'1','b':'2'},{'a':'2','c':'2'})==['a','b','c']

def test_ast():
    assert ast_equal('x = 1','x = (1) # comment')
    assert not ast_equal('x=1','x=2')
    assert not ast_equal('x=1','x=')

def test_mutation():
    assert mutate('abc','b','x')=='axc'
    with pytest.raises(ValueError): mutate('bbb','b','x')
    with pytest.raises(ValueError): mutate('abc','x','y')

def test_coverage_gate():
    d,e=policy_decisions(['a'],['a'],['a'],False,True,True,True)
    assert e and not d[POLICIES[3]] and not d[POLICIES[2]]
    d,e=policy_decisions(['a'],['a'],['a'],True,True,True,True)
    assert d[POLICIES[3]] and not d[POLICIES[2]]

def test_missing_approval_binding_context():
    for a,b,c in [(False,True,True),(True,False,True),(True,True,False)]:
        d,e=policy_decisions([],[],[],True,a,b,c)
        assert not d[POLICIES[3]]
