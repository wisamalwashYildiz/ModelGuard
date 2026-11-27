import pytest
from modelguard.source_certificate import certificate, FILES
from experiments.upstream_release_gate import release_sources
from test_upstream_release_gate import make_fixture

@pytest.fixture
def versions(tmp_path):
    make_fixture(tmp_path)
    return release_sources(tmp_path)


def test_hardened_self_certified(versions):
    x=certificate(versions['hardened'], versions['hardened'])
    assert x['status']=='CERTIFIED_RELATIVE'
    assert x['baseline_source_digest']==x['candidate_source_digest']

@pytest.mark.parametrize('name',['harmless_comment','harmless_metadata'])
def test_preapproved_edits_certify(versions,name):
    x=certificate(versions['hardened'],versions[name]);assert x['status']=='CERTIFIED_RELATIVE'
    assert x['baseline_source_digest']!=x['candidate_source_digest']

@pytest.mark.parametrize('name',['upstream_original','flipped_response_label','suppressed_attack',
    'force_attack','feature_mapping_corruption','ignore_env_threshold','error_status_200'])
def test_other_changes_never_certify(versions,name):
    x=certificate(versions['hardened'],versions[name]);assert x['status']=='REVIEW_REQUIRED'


def test_altered_schema_rejected(versions):
    other=dict(versions['hardened']);other['app/schemas.py']+='\nX=1\n'
    assert certificate(versions['hardened'],other)['status']=='REVIEW_REQUIRED'


def test_added_modelguard_side_effect_rejected(versions):
    other=dict(versions['hardened']);other['app/inference.py']+='\nModelService.predict = lambda self, payload: None\n'
    assert certificate(versions['hardened'],other)['status']=='REVIEW_REQUIRED'


def test_nonliteral_metadata_version_not_certified(versions):
    other=dict(versions['hardened']);other['app/inference.py']=other['app/inference.py'].replace(
       '"service_version": "0.1.0",','"service_version": __import__("os").system("echo hi"),')
    assert certificate(versions['hardened'],other)['status']=='REVIEW_REQUIRED'


def test_wrong_file_set_rejected(versions):
    other=dict(versions['hardened']);other.pop('app/main.py')
    assert certificate(versions['hardened'],other)['reason']=='FILE_SET_MISMATCH'


def test_unparseable_source_rejected(versions):
    other=dict(versions['hardened']);other['app/main.py']='def ????'
    assert certificate(versions['hardened'],other)['reason']=='UNPARSEABLE_SOURCE'


def test_metadata_method_other_change_rejected(versions):
    other=dict(versions['hardened']);other['app/inference.py']=other['app/inference.py'].replace(
        '"service_version": "0.1.0",','"service_version": "0.1.1", "unsafe": 1,')
    assert certificate(versions['hardened'],other)['status']=='REVIEW_REQUIRED'


def test_certificate_campaign_with_local_fixture(tmp_path, monkeypatch):
    import experiments.source_certificate_campaign as module
    make_fixture(tmp_path/'upstream')
    monkeypatch.setattr(module,'obtain_upstream',lambda root,offline:{'fixture':'local'})
    summary=module.run(str(tmp_path/'upstream'),str(tmp_path/'output'),offline=True)
    assert summary['certified_relative']==3
    assert summary['review_required']==7
    assert summary['statuses']['upstream_original']=='REVIEW_REQUIRED'
    assert summary['statuses']['harmless_comment']=='CERTIFIED_RELATIVE'
    assert (tmp_path/'output'/'source_certificate_summary.json').is_file()
    assert (tmp_path/'output'/'source_certificate_releases.csv').is_file()
