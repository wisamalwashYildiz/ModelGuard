from __future__ import annotations
import hashlib, zipfile
import pytest
from experiments.real_commit_ast_audit import compare_scoped_ast, read_verified_source

@pytest.mark.parametrize(('left','right'), [
 ('x = (1 + 2)\n', 'x=(1+2)\n'),
 ('d = {"a": 1}\n', '# note\nd={"a":1}\n'),
 ('def f(x):\n    return x >= 0\n', 'def f(x):\n  return x>=0\n'),
])
def test_ast_identical_format_changes(left, right):
    assert compare_scoped_ast(left,right)=='SAME_PYTHON_AST'

@pytest.mark.parametrize(('left','right'), [
 ('return_value = x >= 0', 'return_value = x > 0'),
 ('x = dict(a=1)', 'x = dict(a=2)'),
 ('def f(x): return x', 'def f(x): return x + 1'),
])
def test_ast_changes_fail_closed(left,right):
    assert compare_scoped_ast(left,right)=='REVIEW_REQUIRED_AST_CHANGED'

def test_bad_python_requires_review():
    assert compare_scoped_ast('x=1', 'x=')=='REVIEW_REQUIRED_UNPARSEABLE'

def test_archive_bytes_must_match_expected_hash(tmp_path):
    sha='a'*40
    with zipfile.ZipFile(tmp_path/(sha+'.zip'),'w') as z:
        z.writestr('repo-'+sha+'/app/inference.py','x=1\n')
    good=hashlib.sha256(b'x=1\n').hexdigest()
    assert read_verified_source(sha,'app/inference.py',tmp_path,good)=='x=1\n'
    with pytest.raises(ValueError,match='digest mismatch'):
        read_verified_source(sha,'app/inference.py',tmp_path,'0'*64)
