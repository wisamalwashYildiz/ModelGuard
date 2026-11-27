"""Independent before/after FastAPI hardening observation on pinned upstream commits.

No novelty claim: one genuine behavioral improvement, not universal safety,
reusable certificates, deployed model equivalence, or signed provenance.
The source bytes are checked against cached Git trees before each run.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

from experiments.independent_history_audit import verified_snapshot

BEFORE = 'd75e28574f3f3ea9459e9ea5fde8614fae1c7a47'
AFTER = '847cfc3448e49c9eb9da889cd6b404aeff913329'
NEEDED = ('app/__init__.py', 'app/inference.py', 'app/main.py', 'app/monitoring.py', 'app/schemas.py', 'reports/sample_prediction_request.json')


def classify_observation(before: dict, after: dict) -> dict:
    """Make an explicit, narrow conclusion; never infer broad safety."""
    old_failed = (before.get('startup') == 'FAILED' and before.get('exception_type') == 'FileNotFoundError')
    new_degraded = (after.get('startup') == 'STARTED' and after.get('health_status') == 200
                    and after.get('health_model_loaded') is False and after.get('health_state') == 'degraded'
                    and after.get('predict_status') == 503 and after.get('predict_error') == 'model_not_loaded')
    return {
        'observed_before_startup_missing_model_failure': old_failed,
        'observed_after_degraded_health_and_503': new_degraded,
        'genuine_hardening_behavior_observed': bool(old_failed and new_degraded),
        'full_end_to_end_security_approved': False,
        'general_behavioral_equivalence': 'NOT_CLAIMED_INTENTIONAL_BEHAVIOR_CHANGE',
    }


def extract_verified(commit: str, cache: Path, destination: Path) -> dict:
    """Extract only required files, from a ZIP validated against Git blob identities."""
    digests = verified_snapshot(commit, cache, offline=True)
    with zipfile.ZipFile(cache / (commit + '.zip')) as z:
        for path in NEEDED:
            if path not in digests:
                if path == 'app/__init__.py':
                    (destination / path).parent.mkdir(parents=True, exist_ok=True)
                    (destination / path).write_text('', encoding='utf-8')
                    continue
                raise ValueError(f'Missing required versioned file: {commit} {path}')
            matches = [n for n in z.namelist() if n.endswith('/' + path)]
            if len(matches) != 1:
                raise ValueError('Missing or ambiguous snapshot member ' + path)
            data = z.read(matches[0])
            if hashlib.sha256(data).hexdigest() != digests[path]:
                raise ValueError('Source changed after snapshot verification: ' + path)
            dest = destination / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
    return {'commit': commit, 'source_sha256': {k:digests[k] for k in NEEDED if k in digests}}


def observe_worker(snapshot: Path) -> dict:
    """Executed only in an isolated subprocess with no model binaries present."""
    sys.path.insert(0, str(snapshot.resolve()))
    # The upstream FastAPI source imports from `app` at runtime.
    from fastapi.testclient import TestClient
    from app.main import app
    result: dict = {'startup':'UNKNOWN'}
    try:
        with TestClient(app) as client:
            result['startup'] = 'STARTED'
            health = client.get('/health')
            result['health_status'] = health.status_code
            result['health_model_loaded'] = health.json().get('model_loaded')
            result['health_state'] = health.json().get('status')
            payload = json.loads((snapshot / 'reports/sample_prediction_request.json').read_text(encoding='utf-8'))
            response = client.post('/predict', json=payload)
            result['predict_status'] = response.status_code
            result['predict_error'] = response.json().get('error')
    except Exception as exc:
        result['startup'] = 'FAILED' if result['startup'] != 'STARTED' else 'STARTED_WITH_ERROR'
        result['exception_type'] = type(exc).__name__
        result['exception_summary'] = str(exc)[:160]
    return result


def audit(cache: Path, output: Path) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    observations = {}
    identities = {}
    with tempfile.TemporaryDirectory(prefix='mg_real_hardening_') as tmp:
        for tag, sha in (('before', BEFORE), ('after', AFTER)):
            dest = Path(tmp) / tag
            dest.mkdir()
            identities[tag] = extract_verified(sha, cache, dest)
            # Prevent accidental reuse of project model paths. The snapshot has no models.
            env = dict(os.environ)
            env.pop('NETSHIELD_THRESHOLD', None)
            result = subprocess.run(
                [sys.executable, '-m', 'experiments.real_hardening_differential', '--worker', str(dest)],
                capture_output=True, text=True, check=False, env=env, timeout=70,
            )
            if result.returncode:
                raise RuntimeError(f'{tag} upstream child failed: {result.stderr[-1500:]}')
            observations[tag] = json.loads(result.stdout.strip())
    assessment = classify_observation(observations['before'], observations['after'])
    summary = {
        'repository': 'Sukulli/Network-Anomaly-Detector',
        'case': 'model_artifact_missing_on_startup_and_prediction',
        'verified_commits': identities,
        'observations': observations,
        'assessment': assessment,
        'limitations': [
            'One upstream real hardening commit from one author and one codebase',
            'No upstream model artifact available; both processes intentionally test absent model',
            'The two versions are intentionally not equivalent on this failure path',
            'No proof for normal inference, authentication, threshold validation or unseen attack traffic',
            'Does not approve security baseline or claim a new formal verification algorithm',
            'Observed behavior depends on local pinned Python and installed library versions',
            'Literature remains frozen',
        ],
    }
    (output / 'real_hardening_differential_summary.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    return summary


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cache', default='results/upstream_commit_cache')
    p.add_argument('--output', default='results/real_hardening_differential')
    p.add_argument('--worker', default=None)
    a = p.parse_args()
    if a.worker:
        print(json.dumps(observe_worker(Path(a.worker))))
    else:
        summary = audit(Path(a.cache), Path(a.output))
        print(json.dumps(summary, indent=2))

if __name__ == '__main__':
    main()
