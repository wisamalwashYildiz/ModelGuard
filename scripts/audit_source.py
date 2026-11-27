"""Non-executing source review of the open-source IDS reference implementation.

Use a locally downloaded, trusted source tree. This tool never loads pickle files,
never executes the service, and reports patterns requiring human confirmation.
"""
from pathlib import Path
import argparse,json,re

def audit(root):
    root=Path(root)
    path=root/'app'/'inference.py'
    if not path.is_file():return {'status':'ERROR','detail':'app/inference.py not found'}
    s=path.read_text(encoding='utf-8')
    load=re.search(r'def _load_threshold\(.*?(?=\n    def |\Z)',s,re.S)
    body=load.group(0) if load else ''
    return {'status':'REVIEW','file':str(path),'has_env_threshold':('NETSHIELD_THRESHOLD' in body),
      'uses_float_cast':('float(' in body),'has_explicit_finite_guard':('math.isfinite' in body or 'np.isfinite' in body),
      'has_explicit_probability_bounds':bool(re.search(r'0\s*<=|<=\s*1|0\s*<|<\s*1',body)),
      'note':'Static source review only. Findings are not proof of exploitability or runtime behavior.'}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('repo_dir');a=p.parse_args();print(json.dumps(audit(a.repo_dir),indent=2))
