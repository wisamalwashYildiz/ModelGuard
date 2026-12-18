"""Pre-mutation inventory discovery and comparison on pinned upstream source."""
import argparse
import csv
import json
from pathlib import Path
from modelguard.obligation_registry import HTTP_OBLIGATIONS
from modelguard.dependency_analysis import analyze
from modelguard.dependency_validation import validate
from experiments.upstream_api_contract import verify_source

MANUAL = ('app/inference.py','app/main.py','app/schemas.py','app/monitoring.py')

def run(root, output):
    pinned = verify_source(root)
    rows, manifests = [], []
    for o in HTTP_OBLIGATIONS:
        d = analyze(root, o.entry)
        h = sorted(set(MANUAL) | set(d['files']))
        v = validate(MANUAL, d, (), o.context)
        manifests.append({'obligation': o.__dict__, 'manual': MANUAL, 'static': d, 'hybrid_files': h, 'hybrid_context': o.context, 'comparison': v})
        rows.append({'obligation': o.name, 'manual_count': len(MANUAL), 'static_count': len(d['files']), 'hybrid_count': len(h), 'additional_static': ';'.join(v['missing_static']), 'unresolved_flags': len(d['unresolved']), 'coverage_established': False})
    output.mkdir(parents=True, exist_ok=False)
    (output/'inventory_manifest.json').write_text(json.dumps({'pinned_blobs': pinned,'inventories': manifests},indent=2,sort_keys=True)+'\n',encoding='utf-8')
    with (output/'inventory_comparison.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    print(json.dumps(rows,indent=2))

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--source',type=Path,required=True); p.add_argument('--output',type=Path,required=True); a=p.parse_args(); run(a.source,a.output)
