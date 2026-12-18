from experiments.dependency_robustness import observations,variants,identity,decisions

def test_unknown_observation():
    assert all(v is None for v in observations({'startup':'FAILED'}).values())

def test_observed_violation():
    assert observations({'health_status':201})['health_http_200'] is False

def test_inventory_counts():
    assert len(list(variants(['a','b','c','d','e'])))==22

def test_omission_detected(tmp_path):
    a=tmp_path/'a'; b=tmp_path/'b'; a.mkdir(); b.mkdir()
    for root,content in [(a,'old'),(b,'new')]:
        (root/'x').write_text('same'); (root/'y').write_text(content)
    flags,check,_=decisions(a,b,['x'],{'files':{'x':'','y':''},'unresolved':[]},[])
    assert flags==(True,False,False) and check['missing_static']==['y']

def test_conservative_abstention(tmp_path):
    (tmp_path/'x').write_text('same')
    flags,_,_=decisions(tmp_path,tmp_path,['x'],{'files':{'x':''},'unresolved':[]},[])
    assert flags==(True,True,False)
