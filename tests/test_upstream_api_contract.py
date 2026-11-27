"""Isolated regression tests; full upstream run requires network and real CSVs."""
import io, zipfile
from pathlib import Path
import pytest
from experiments.upstream_api_contract import (PINNED,git_blob_sha,extract_pinned_zip,verify_source,obtain_upstream)

def test_git_object_hash():
    assert git_blob_sha(b'hello\n')=='ce013625030ba8dba906f756967f9e9ca394464a'

def test_reject_wrong_source(tmp_path):
    for k in PINNED:
        f=tmp_path/k;f.parent.mkdir(parents=True,exist_ok=True);f.write_text('fake')
    with pytest.raises(ValueError,match='Unrecognized upstream source'):
        verify_source(tmp_path)

def test_offline_missing_source(tmp_path):
    with pytest.raises(FileNotFoundError):
        obtain_upstream(tmp_path,offline=True)

def test_reject_missing_archive_file(tmp_path):
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w') as z:z.writestr('repo/app/main.py','fake')
    with pytest.raises(ValueError,match='Expected one upstream file'):
        extract_pinned_zip(buf.getvalue(),tmp_path)

def test_reject_tampered_archive(tmp_path):
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w') as z:
        for key in PINNED:z.writestr('repo/'+key,'tampered')
    with pytest.raises(ValueError,match='Unrecognized upstream source'):
        extract_pinned_zip(buf.getvalue(),tmp_path)

def test_inputs_use_predeclared_commit():
    from experiments.upstream_api_contract import COMMIT
    assert len(COMMIT)==40 and len(PINNED)==4
